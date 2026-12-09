// Shared by tests/unit/self-supply-chain.test.ts (this repo's Dockerfile, actions, workflows) and the
// tests of the workflows that live outside this tree: finds every npm/pip install command of a script
// with the same command splitter install_guard uses, and tells whether it runs through safe-chain
// (spec 2026-12-09 §A).
import { parse as parseYaml } from 'yaml';
import { isInstallCommand, splitCommands, stripLeading } from '../../src/core/install-guard.js';

/** The one pinned safe-chain release (docker/checksums.txt, every fetch step). */
export const SAFE_CHAIN_VERSION = '1.5.30';
export const SAFE_CHAIN_SHA256 = 'ad551abb1d6450150a2687f3e8f72c1d584a7d6f436c911956cba9a2005fdc42';
export const SAFE_CHAIN_URL = 'https://github.com/AikidoSec/safe-chain/releases/download/${SAFE_CHAIN_VERSION}/safe-chain-linuxstatic-x64';

/** Literal paths the install lines call safe-chain by (quotes removed). */
export const RUNNER_SAFE_CHAIN = '$RUNNER_TEMP/safe-chain/safe-chain';
export const IMAGE_SAFE_CHAIN = '/opt/safe-chain/safe-chain';

export interface InstallUse {
  /** 'npm' or 'pip' (the package manager the install runs). */
  pm: string;
  /** The command's words, quotes removed (leading VAR=x kept). */
  raw: string[];
  /** The path safe-chain was called by, or null when the install is not wrapped. */
  via: string | null;
  /** Index among all commands of the script (for the verify-before-install order). */
  index: number;
}

export interface ScriptCheck {
  installs: InstallUse[];
  /** pm -> index of the first `safe-chain <pm> safe-chain-verify`. */
  verify: Map<string, number>;
}

function base(word: string): string {
  return word.split('/').filter((p) => p !== '').pop() ?? word;
}

function pmOf(word: string): string {
  const b = base(word);
  return /^pip(3(\.\d+)?)?$/.test(b) || /^python(\d+(\.\d+)?)?$/.test(b) ? 'pip' : b;
}

const SHELL_KEYWORDS = new Set(['if', 'then', 'else', 'elif', 'do', 'while', 'until', '!', '{']);

/** Every install (wrapped or not) and every safe-chain verify of one shell script. */
export function checkScript(text: string): ScriptCheck {
  const installs: InstallUse[] = [];
  const verify = new Map<string, number>();
  splitCommands(text).forEach((cmd, index) => {
    const words = stripLeading(cmd.words);
    const first = words[0];
    if (first === undefined) return;
    // The retry loop's `do <install>` (Dockerfile RUN with `\` joins): the command starts after the keyword.
    let k = 0;
    while (k < cmd.words.length && SHELL_KEYWORDS.has(cmd.words[k]!)) k++;
    const raw = cmd.words.slice(k);
    if (base(first) === 'safe-chain') {
      const inner = words.slice(1);
      if (inner[1] === 'safe-chain-verify') {
        const pm = pmOf(inner[0] ?? '');
        if (!verify.has(pm)) verify.set(pm, index);
        return;
      }
      if (isInstallCommand(inner)) installs.push({ pm: pmOf(inner[0]!), raw, via: first, index });
      return;
    }
    if (isInstallCommand(words)) installs.push({ pm: pmOf(first), raw, via: null, index });
  });
  return { installs, verify };
}

export interface StepScript {
  /** `<job>#<step index>` (workflow) or `composite#<step index>`. */
  where: string;
  run: string;
  env: Record<string, unknown>;
}

interface Step {
  run?: string;
  env?: Record<string, unknown>;
}

/** The `run:` scripts of a workflow or composite action, job by job, in step order. */
export function yamlJobs(text: string): Map<string, StepScript[]> {
  const doc = parseYaml(text) as { jobs?: Record<string, { steps?: Step[] }>; runs?: { steps?: Step[] } };
  const out = new Map<string, StepScript[]>();
  const add = (job: string, steps: Step[] | undefined) => {
    out.set(
      job,
      (steps ?? []).map((s, i) => ({ where: `${job}#${i}`, run: typeof s.run === 'string' ? s.run : '', env: s.env ?? {} })),
    );
  };
  if (doc.jobs !== undefined) for (const [id, job] of Object.entries(doc.jobs)) add(id, job.steps);
  if (doc.runs !== undefined) add('composite', doc.runs.steps);
  return out;
}

/**
 * The rules every install obeys (spec §A1, §A2); returns the problems (empty = fine).
 * `workflowCache`: npm must use the job-local cache ($RUNNER_TEMP/npm-cache).
 */
export function problemsOf(where: string, check: ScriptCheck, literal: string, workflowCache: boolean): string[] {
  const out: string[] = [];
  for (const use of check.installs) {
    const line = `${where}: ${use.raw.join(' ')}`;
    if (use.via !== literal) {
      out.push(`${line} — not run through ${literal}`);
      continue;
    }
    const v = check.verify.get(use.pm);
    if (v === undefined || v > use.index) out.push(`${line} — no "safe-chain ${use.pm} safe-chain-verify" before it`);
    if (use.pm === 'npm' && !use.raw.includes('--ignore-scripts')) out.push(`${line} — npm without --ignore-scripts`);
    if (use.pm === 'npm' && workflowCache && use.raw[use.raw.indexOf('--cache') + 1] !== '$RUNNER_TEMP/npm-cache') {
      out.push(`${line} — npm without --cache $RUNNER_TEMP/npm-cache`);
    }
    if (use.pm === 'pip') {
      if (!use.raw.includes('--no-cache-dir')) out.push(`${line} — pip without --no-cache-dir`);
      // safe-chain runs the pip found on PATH: the venv's bin must come first, for this command only.
      if (!/^PATH=\S+\/bin:\$PATH$/.test(use.raw[0] ?? '')) out.push(`${line} — pip not called as PATH="<venv>/bin:$PATH" safe-chain pip`);
    }
  }
  return out;
}

export function countOf(installs: InstallUse[], pm: string): number {
  return installs.filter((u) => u.pm === pm).length;
}

/**
 * A workflow / composite action: every job that installs first fetches safe-chain in an earlier step
 * (pinned URL, saved as $RUNNER_TEMP/safe-chain/safe-chain, checked with sha256sum -c), then wraps each
 * install; nothing puts safe-chain on PATH / GITHUB_PATH / GITHUB_ENV. `fetches` are the fetch steps' env.
 */
export function checkWorkflow(rel: string, text: string): { installs: InstallUse[]; problems: string[]; fetches: Array<Record<string, unknown>> } {
  const installs: InstallUse[] = [];
  const problems: string[] = [];
  const fetches: Array<Record<string, unknown>> = [];
  for (const [job, steps] of yamlJobs(text)) {
    let fetched = -1;
    steps.forEach((step, i) => {
      if (step.run.includes('safe-chain-linuxstatic-x64')) {
        fetches.push(step.env);
        if (fetched === -1) fetched = i;
        if (!step.run.includes(SAFE_CHAIN_URL)) problems.push(`${rel} ${step.where}: the download URL is not ${SAFE_CHAIN_URL}`);
        if (!step.run.includes('cd "$RUNNER_TEMP/safe-chain"') || !step.run.includes('-o safe-chain')) {
          problems.push(`${rel} ${step.where}: not saved as $RUNNER_TEMP/safe-chain/safe-chain`);
        }
        if (!step.run.includes('echo "${SAFE_CHAIN_SHA256}  safe-chain" | sha256sum -c -')) problems.push(`${rel} ${step.where}: no sha256 check`);
      }
      const check = checkScript(step.run);
      installs.push(...check.installs);
      if (check.installs.length > 0 && (fetched === -1 || fetched >= i)) {
        problems.push(`${rel} ${step.where}: installs before any step of job ${job} fetched safe-chain`);
      }
      problems.push(...problemsOf(`${rel} ${step.where}`, check, RUNNER_SAFE_CHAIN, true));
    });
  }
  for (const line of text.split('\n')) {
    if (line.trim().startsWith('#')) continue; // comments may say what is not done
    if (/safe-chain/.test(line) && /GITHUB_PATH|GITHUB_ENV|export PATH|setup-ci/.test(line)) problems.push(`${rel}: ${line.trim()}`);
  }
  return { installs, problems, fetches };
}

/** Every safe-chain version / sha256 a file pins (any of the forms used in this repo). */
export function pinsIn(text: string): { versions: string[]; sha256s: string[] } {
  const versions: string[] = [];
  const sha256s: string[] = [];
  for (const m of text.matchAll(/SAFE_CHAIN_VERSION[=:]\s*['"]?([0-9][0-9.]*)/g)) versions.push(m[1]!);
  for (const m of text.matchAll(/safe-chain\/releases\/download\/([0-9][0-9.]*)\//g)) versions.push(m[1]!);
  for (const m of text.matchAll(/SAFE_CHAIN_SHA256:\s*['"]?([0-9a-f]+)/g)) sha256s.push(m[1]!);
  for (const m of text.matchAll(/([0-9a-f]{64})\s+safe-chain-linuxstatic-x64/g)) sha256s.push(m[1]!);
  for (const m of text.matchAll(/--checksum=sha256:([0-9a-f]+) \S*safe-chain/g)) sha256s.push(m[1]!);
  for (const m of text.matchAll(/echo "([0-9a-f]{64}) +\/opt\/safe-chain\/safe-chain"/g)) sha256s.push(m[1]!);
  return { versions, sha256s };
}

export interface DockerInstruction {
  keyword: string;
  body: string;
}

/** Dockerfile stages (split at FROM), each a list of instructions with `\` continuations joined. */
export function dockerStages(text: string): DockerInstruction[][] {
  const stages: DockerInstruction[][] = [];
  let pending = '';
  for (const raw of text.split('\n')) {
    const line = raw.trimEnd();
    if (line.trim().startsWith('#')) continue; // comment lines, also inside a continued RUN
    if (line.endsWith('\\')) {
      pending += `${line.slice(0, -1)} `;
      continue;
    }
    const full = (pending + line).trim();
    pending = '';
    if (full === '') continue;
    const m = /^(\S+)\s*(.*)$/s.exec(full)!;
    const ins = { keyword: m[1]!.toUpperCase(), body: m[2]! };
    if (ins.keyword === 'FROM') stages.push([]);
    if (stages.length === 0) stages.push([]);
    stages[stages.length - 1]!.push(ins);
  }
  return stages;
}

/**
 * Every safe-chain-wrapped install of a script sits in the 3-try loop (a transient registry failure is
 * retried; a malware block fails every try, and the 3rd failure exits 1):
 *   for attempt in 1 2 3; do
 *     <safe-chain> <pm> <install ...> && break
 *     if [ "$attempt" = 3 ]; then exit 1; fi
 *     ... sleep N
 *   done
 * Returns the problems (empty = fine) and how many wrapped installs it looked at.
 */
export function retryProblems(where: string, text: string): { problems: string[]; wrapped: number } {
  const cmds = splitCommands(text).map((c) => c.words);
  const problems: string[] = [];
  let wrapped = 0;
  const is = (i: number, ...w: string[]) => {
    const c = cmds[i];
    return c !== undefined && c.length === w.length && c.every((x, j) => x === w[j] || (w[j] === '$attempt' && x === '$$attempt'));
  };
  cmds.forEach((words, i) => {
    const s = stripLeading(words);
    if (s[0] === undefined || base(s[0]) !== 'safe-chain' || s[2] === 'safe-chain-verify' || !isInstallCommand(s.slice(1))) return;
    wrapped++;
    const line = `${where}: ${s.join(' ')}`;
    // `do` is its own command (`...; do` then a new line) or leads the install (`do \` joined in a RUN).
    const loopAt = words[0] === 'do' ? i - 1 : is(i - 1, 'do') ? i - 2 : -1;
    if (loopAt < 0 || !is(loopAt, 'for', 'attempt', 'in', '1', '2', '3')) problems.push(`${line} — not inside "for attempt in 1 2 3; do"`);
    if (!is(i + 1, 'break')) problems.push(`${line} — not followed by "&& break"`);
    if (!is(i + 2, 'if', '[', '$attempt', '=', '3', ']') || !is(i + 3, 'then', 'exit', '1') || !is(i + 4, 'fi')) {
      problems.push(`${line} — the 3rd failure does not "exit 1"`);
    }
    const end = cmds.findIndex((c, j) => j > i && c.length === 1 && c[0] === 'done');
    if (end < 0 || !cmds.slice(i + 5, end).some((c) => c[0] === 'sleep')) problems.push(`${line} — no sleep before the next try`);
  });
  return { problems, wrapped };
}

/** Every `npx` call on a file's non-comment lines, and those whose first argument is not --no-install. */
export function npxCalls(text: string): { calls: string[]; bad: string[] } {
  const calls: string[] = [];
  const bad: string[] = [];
  for (const line of text.split('\n')) {
    if (line.trim().startsWith('#')) continue;
    for (const m of line.matchAll(/(?:^|[\s;&|(`'"])npx(?:\s+(\S+))?/g)) {
      calls.push(line.trim());
      if (m[1] !== '--no-install') bad.push(line.trim());
    }
  }
  return { calls, bad };
}

// install_guard (docs/review/2026-12-09-supply-chain-guard-scope.md §C): an in-process check that
// finds GitHub Actions jobs and composite actions which install dependencies without the safe-chain
// guard. It reads only `.github/workflows/*.yml|yaml`, the composite actions those call with
// `uses: ./<dir>`, `.github/actions/**/action.yml|yaml` and the root `action.yml|yaml` — never a
// config file of the scanned repo (ADR-0010). Matching is lexical on `run:` text; what it cannot see
// (scripts, variables, actions that install inside) is listed in the spec's "保証しないこと".
import { lstatSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { join, posix } from 'node:path';
import { LineCounter, isAlias, isMap, isScalar, isSeq, parseDocument, visit, type Document, type Scalar, type YAMLMap } from 'yaml';
import type { ScanExecResult } from './pipeline.js';

export const INSTALL_GUARD_RULE = 'install-without-safe-chain';
export const INSTALL_GUARD_MAX_FILE_BYTES = 1024 * 1024;
export const INSTALL_GUARD_MAX_FILES = 200;
/** Nested `uses: ./<dir>` composites are expanded this many levels deep at most. */
export const INSTALL_GUARD_MAX_DEPTH = 5;
export const INSTALL_GUARD_NOTHING_NOTE = 'no GitHub Actions workflows or composite actions to check';

/**
 * How to fix it (spec C5). Put in every finding's message.
 */
export const INSTALL_GUARD_FIX =
  'Fix: install the safe-chain binary pinned by version and sha256, and wrap the install explicitly, ' +
  'e.g. `safe-chain npm ci` (preferred: commands such as sudo, `poetry run` or an alias can get around the `safe-chain setup-ci` shim, ' +
  'and this check does not find them; if you use setup-ci anyway, run it in its own step after every setup-* step and right before the install).';

// ------------------------------------------------------------------ lexing (spec C2)

/** One simple command of a `run:` script: its words (quotes removed) and the 0-based physical line it starts on. */
export interface ShellCommand {
  words: string[];
  line: number;
}

/** One logical line (after `\` joins): the commands on it. */
interface LogicalLine {
  line: number;
  commands: string[][];
  /** For each command, the offset (in the whole `run:` text) of its first character. */
  starts: number[];
}

const SEPARATORS = new Set([';', '&', '|', '(', ')']);

/** `origin[j]` is the offset in the whole `run:` text of `text[j]`. */
function lexLogical(text: string, line: number, origin: readonly number[]): LogicalLine {
  const commands: string[][] = [];
  const starts: number[] = [];
  let words: string[] = [];
  let cur = '';
  let inWord = false;
  let quote: "'" | '"' | null = null;
  let cmdStart = -1;
  const flushWord = () => {
    if (inWord) words.push(cur);
    cur = '';
    inWord = false;
  };
  const flushCommand = () => {
    flushWord();
    if (words.length > 0) {
      commands.push(words);
      starts.push(cmdStart < 0 ? (origin[0] ?? 0) : (origin[cmdStart] ?? 0));
    }
    words = [];
    cmdStart = -1;
  };
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    if (quote === null && cmdStart < 0 && words.length === 0 && !inWord && c !== ' ' && c !== '\t' && c !== '\r' && c !== '#' && !SEPARATORS.has(c)) {
      cmdStart = i;
    }
    if (quote === "'") {
      if (c === "'") quote = null;
      else cur += c;
      continue;
    }
    if (quote === '"') {
      const next = text[i + 1];
      if (c === '\\' && next !== undefined && '"\\$`'.includes(next)) {
        cur += next;
        i++;
      } else if (c === '"') quote = null;
      else cur += c;
      continue;
    }
    if (c === '\\' && i + 1 < text.length) {
      cur += text[i + 1];
      i++;
      inWord = true;
      continue;
    }
    if (c === "'" || c === '"') {
      quote = c;
      inWord = true;
      continue;
    }
    if (c === '#' && !inWord) break; // a comment runs to the end of the line
    if (c === ' ' || c === '\t' || c === '\r') {
      flushWord();
      continue;
    }
    if (SEPARATORS.has(c)) {
      flushCommand();
      continue;
    }
    cur += c;
    inWord = true;
  }
  flushCommand();
  return { line, commands, starts };
}

function logicalLines(text: string): LogicalLine[] {
  const physical = text.split('\n');
  const lineStart: number[] = [];
  let off = 0;
  for (const p of physical) {
    lineStart.push(off);
    off += p.length + 1;
  }
  const stripCr = (s: string) => (s.endsWith('\r') ? s.slice(0, -1) : s);
  const out: LogicalLine[] = [];
  for (let i = 0; i < physical.length; i++) {
    const start = i;
    // Linear in the length of the joined line (review r1 P1): the pieces are collected and joined once,
    // the origin array only grows by push, and the line end is checked with endsWith.
    const parts: string[] = [];
    const origin: number[] = [];
    let cur = stripCr(physical[i]!);
    for (let j = 0; j < cur.length; j++) origin.push(lineStart[i]! + j);
    while (cur.endsWith('\\') && !cur.endsWith('\\\\') && i + 1 < physical.length) {
      // The joining space keeps the origin of the removed `\` (already the last origin entry).
      parts.push(cur.slice(0, -1), ' ');
      i++;
      cur = stripCr(physical[i]!);
      for (let j = 0; j < cur.length; j++) origin.push(lineStart[i]! + j);
    }
    parts.push(cur);
    out.push(lexLogical(parts.join(''), start, origin));
  }
  return out;
}

/** Every simple command of a `run:` script (spec C2: `\` joins, `#` comments, newline / && / || / ; / | split, quotes removed). */
export function splitCommands(text: string): ShellCommand[] {
  const out: ShellCommand[] = [];
  for (const l of logicalLines(text)) for (const words of l.commands) out.push({ words, line: l.line });
  return out;
}

// ------------------------------------------------------------------ classifying a command

const ASSIGNMENT = /^[A-Za-z_][A-Za-z0-9_]*\+?=/;
/** Shell words that only lead into the real command (`if npm ci; then`, `do npm ci`). */
const LEADING_KEYWORDS = new Set(['if', 'then', 'else', 'elif', 'do', 'while', 'until', '!', '{', 'exec', 'command', 'nohup']);
const SUDO_VALUE_FLAGS = new Set(['-u', '-g', '-C', '-h', '-p', '-U', '-r', '-t', '-D', '-R', '-T']);
const ENV_VALUE_FLAGS = new Set(['-u', '-C', '-S', '--unset', '--chdir', '--split-string']);

/** Drops the leading `VAR=x`, `sudo`, `env`, `time` (and shell keywords) of a command. */
export function stripLeading(words: readonly string[]): string[] {
  let i = 0;
  for (;;) {
    const w = words[i];
    if (w === undefined) break;
    if (ASSIGNMENT.test(w) || LEADING_KEYWORDS.has(w)) {
      i++;
      continue;
    }
    if (w === 'sudo' || w === 'env' || w === 'time') {
      const valueFlags = w === 'sudo' ? SUDO_VALUE_FLAGS : w === 'env' ? ENV_VALUE_FLAGS : new Set<string>();
      i++;
      while (words[i] !== undefined && words[i]!.startsWith('-')) {
        i += valueFlags.has(words[i]!) ? 2 : 1;
      }
      continue;
    }
    break;
  }
  return words.slice(i);
}

/** The flags that take a value and may come before a package manager's subcommand (spec C2). */
const VALUE_FLAGS = new Set(['--prefix', '-C', '--dir', '--filter', '--cwd', '--workspace', '--directory', '--project']);
/** npm's global flags that take a value (`npm --loglevel warn ci`). */
const NPM_VALUE_FLAGS = new Set([...VALUE_FLAGS, '-w', '--loglevel', '--cache', '--userconfig', '--globalconfig', '--registry']);
/** pnpm: also `--config.<key> <value>` (a prefix, see takesValue). */
const PNPM_VALUE_FLAGS = new Set([...VALUE_FLAGS, '--loglevel', '--reporter', '--registry']);
/** pip's general options that take a value (`pip --python /x install y`). */
const PIP_VALUE_FLAGS = new Set([
  ...VALUE_FLAGS,
  '--python', '--index-url', '-i', '--cache-dir', '--log', '--log-file', '--proxy', '--timeout', '--retries',
  '--cert', '--client-cert', '--trusted-host', '--exists-action', '--extra-index-url', '--keyring-provider',
]);

function takesValue(a: string, valueFlags: ReadonlySet<string>, configPrefix: boolean): boolean {
  if (a.includes('=')) return false;
  return valueFlags.has(a) || (configPrefix && a.startsWith('--config.'));
}

/** The first non-flag word of `args` (the subcommand) and the words after it. */
function subcommand(args: readonly string[], valueFlags: ReadonlySet<string>, configPrefix = false): { sub: string; rest: string[] } | undefined {
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a.startsWith('-')) {
      if (takesValue(a, valueFlags, configPrefix)) i++;
      continue;
    }
    return { sub: a, rest: args.slice(i + 1) };
  }
  return undefined;
}

const NPM_INSTALL = new Set(['ci', 'install', 'i', 'add', 'isntall', 'in', 'ins', 'inst', 'insta', 'instal', 'isnt', 'isnta', 'isntal', 'install-test', 'it', 'install-ci-test', 'cit', 'clean-install']);
const PNPM_INSTALL = new Set(['install', 'i', 'add']);
const BUN_INSTALL = new Set(['install', 'i', 'add']);
const PIP_INSTALL = new Set(['install', 'wheel', 'download']);
const SAFE_CHAIN_PACKAGE = /^@aikidosec\/safe-chain(@\S*)?$/;
const PIP_TOOL = /^pip(3(\.\d+)?)?$/;
const PYTHON_TOOL = /^python(\d+(\.\d+)?)?$/;
/** python flags that take the next word as their value (`-c` is not here: it ends the options). */
const PYTHON_VALUE_FLAGS = new Set(['-W', '-X', '--check-hash-based-pycs']);

/** The tool name of a command word: the path dropped, and a Windows `.cmd` / `.exe` suffix dropped (`npm.cmd`, `pip.exe`). */
function basename(word: string): string {
  const parts = word.split('/').filter((p) => p !== '');
  const last = parts[parts.length - 1] ?? word;
  return last.replace(/\.(cmd|exe)$/i, '');
}

/** True when the only packages named are safe-chain itself (`npm i -g @aikidosec/safe-chain` is not an install to guard). */
function installsOnlySafeChain(rest: readonly string[]): boolean {
  const pkgs = rest.filter((w) => !w.startsWith('-'));
  return pkgs.length > 0 && pkgs.every((p) => SAFE_CHAIN_PACKAGE.test(p));
}

/** True when the command (leading words already stripped) installs dependencies (spec C2). */
export function isInstallCommand(words: readonly string[]): boolean {
  const first = words[0];
  if (first === undefined) return false;
  const tool = basename(first);
  const args = words.slice(1);
  if (tool === 'npm') {
    const s = subcommand(args, NPM_VALUE_FLAGS);
    return s !== undefined && NPM_INSTALL.has(s.sub) && !installsOnlySafeChain(s.rest);
  }
  if (tool === 'pnpm') {
    const s = subcommand(args, PNPM_VALUE_FLAGS, true);
    return s !== undefined && PNPM_INSTALL.has(s.sub) && !installsOnlySafeChain(s.rest);
  }
  if (tool === 'yarn') {
    const s = subcommand(args, VALUE_FLAGS);
    if (s === undefined) return !args.some((a) => ['--version', '-v', '--help', '-h'].includes(a));
    return (s.sub === 'install' || s.sub === 'add') && !installsOnlySafeChain(s.rest);
  }
  if (tool === 'bun') {
    const s = subcommand(args, VALUE_FLAGS);
    return s !== undefined && BUN_INSTALL.has(s.sub) && !installsOnlySafeChain(s.rest);
  }
  if (PIP_TOOL.test(tool)) {
    const s = subcommand(args, PIP_VALUE_FLAGS);
    return s !== undefined && PIP_INSTALL.has(s.sub);
  }
  if (PYTHON_TOOL.test(tool)) {
    for (let i = 0; i < args.length; i++) {
      const a = args[i]!;
      let mod: string | undefined;
      let rest: string[] = [];
      if (a === '-m') {
        mod = args[i + 1];
        rest = args.slice(i + 2);
      } else if (a.startsWith('-m') && a.length > 2) {
        mod = a.slice(2);
        rest = args.slice(i + 1);
      } else if (a === '-c' || (a.startsWith('-c') && a.length > 2)) {
        return false; // `-c <code>`: a program, not -m
      } else if (PYTHON_VALUE_FLAGS.has(a)) {
        i++; // `-W ignore`, `-X utf8`: skip the value too
        continue;
      } else if (a.startsWith('-')) continue;
      if (mod === undefined) return false; // a script, not -m
      if (mod !== 'pip') return false;
      const s = subcommand(rest, PIP_VALUE_FLAGS);
      return s !== undefined && PIP_INSTALL.has(s.sub);
    }
    return false;
  }
  if (tool === 'uv') {
    const s = subcommand(args, VALUE_FLAGS);
    if (s === undefined) return false;
    if (s.sub === 'pip') {
      const s2 = subcommand(s.rest, VALUE_FLAGS);
      return s2 !== undefined && (s2.sub === 'install' || s2.sub === 'sync');
    }
    return s.sub === 'sync' || s.sub === 'add';
  }
  if (tool === 'poetry' || tool === 'pdm') {
    const s = subcommand(args, VALUE_FLAGS);
    return s !== undefined && (s.sub === 'install' || s.sub === 'add');
  }
  if (tool === 'pipx') {
    const s = subcommand(args, VALUE_FLAGS);
    return s !== undefined && s.sub === 'install';
  }
  return false;
}

export type CommandKind = 'wrapped' | 'setup-ci' | 'install' | 'other';

export interface ClassifiedCommand {
  kind: CommandKind;
  /** The tool was called by a path (`/opt/venv/bin/pip`, `"$VENV/bin/pip"`): only the wrapped form protects it (spec C3 c). */
  pathCalled: boolean;
  text: string;
}

/** What one simple command is, for the guard (spec C2, C3). */
export function classifyCommand(raw: readonly string[]): ClassifiedCommand {
  const words = stripLeading(raw);
  const text = words.join(' ').slice(0, 200);
  const first = words[0];
  if (first === undefined) return { kind: 'other', pathCalled: false, text };
  const tool = basename(first);
  const pathCalled = first.includes('/');
  if (tool === 'safe-chain') return { kind: words[1] === 'setup-ci' ? 'setup-ci' : 'wrapped', pathCalled, text };
  if (/^aikido-[a-z0-9.]+$/.test(tool)) return { kind: 'wrapped', pathCalled, text };
  if (isInstallCommand(words)) return { kind: 'install', pathCalled, text };
  return { kind: 'other', pathCalled, text };
}

/**
 * Commands that may put another tool in front of the safe-chain shims in the running shell (review r1 P2): a
 * venv / conda activate, a version manager, `source` / `.` / `eval` of anything. The list is closed on the
 * safe side: every invocation of these tools counts, not only the sub-commands known to change PATH.
 */
const PATH_CHANGING_TOOLS = new Set([
  'source', '.', 'eval',
  'pyenv', 'rbenv', 'nodenv', 'goenv', 'jenv', 'nvm', 'fnm', 'volta', 'asdf', 'mise', 'rtx', 'corepack', 'sdk', 'nvs',
]);
/** `<tool> <sub>` pairs that activate an environment in the running shell. */
const PATH_CHANGING_SUBCOMMANDS: Record<string, ReadonlySet<string>> = {
  conda: new Set(['activate']),
  mamba: new Set(['activate']),
  micromamba: new Set(['activate']),
  poetry: new Set(['shell']),
  pipenv: new Set(['shell']),
  hatch: new Set(['shell']),
  pixi: new Set(['shell']),
};
const DECLARE_TOOLS = new Set(['export', 'declare', 'typeset', 'readonly', 'local']);
const PATH_ASSIGNMENT = /^PATH\+?=/;

/**
 * How a simple command changes PATH: 'rest' when it changes it for the rest of the shell (`export PATH=…`,
 * a bare `PATH=…`, `source x/activate`, `nvm use`, ...), 'this' when only for itself (`PATH=/x:$PATH npm ci`),
 * else 'none'.
 */
export function pathEffect(raw: readonly string[]): 'rest' | 'this' | 'none' {
  const words = stripLeading(raw);
  const prefix = raw.slice(0, raw.length - words.length);
  const assignsPath = prefix.some((w) => PATH_ASSIGNMENT.test(w));
  const first = words[0];
  if (first === undefined) return assignsPath ? 'rest' : 'none';
  const tool = basename(first);
  if (first === '.' || PATH_CHANGING_TOOLS.has(tool)) return 'rest';
  const subs = PATH_CHANGING_SUBCOMMANDS[tool];
  if (subs !== undefined && words.slice(1).some((w) => subs.has(w))) return 'rest';
  if (DECLARE_TOOLS.has(tool) && words.slice(1).some((w) => w === 'PATH' || PATH_ASSIGNMENT.test(w))) return 'rest';
  return assignsPath ? 'this' : 'none';
}

const SHELL_TOOLS = new Set(['bash', 'sh']);

/**
 * The commands inside `bash -c "<script>"` / `sh -c '<script>'` (lexed by the same rules), or null when
 * the command is not a shell given `-c`. Callers go in one level only (a `bash -c` inside is not opened).
 */
export function shellScriptCommands(raw: readonly string[]): string[][] | null {
  const words = stripLeading(raw);
  const first = words[0];
  if (first === undefined || !SHELL_TOOLS.has(basename(first))) return null;
  let hasC = false;
  for (let i = 1; i < words.length; i++) {
    const a = words[i]!;
    if (a === '--') return null;
    if (a.startsWith('--')) continue; // --noprofile, --norc, ...
    if (a.startsWith('-') || a.startsWith('+')) {
      if (a === '-o' || a === '+o' || a === '-O' || a === '+O') {
        i++; // takes an option name
        continue;
      }
      if (a.startsWith('-') && a.slice(1).includes('c')) hasC = true;
      continue;
    }
    return hasC ? splitCommands(a).map((c) => c.words) : null;
  }
  return null;
}

/** True when a logical line runs the official install-safe-chain.sh with `--ci` (spec C3 b). */
function runsInstallScriptWithCi(line: LogicalLine): boolean {
  const words = line.commands.flat();
  return words.some((w) => w.includes('install-safe-chain.sh')) && words.includes('--ci');
}

// ------------------------------------------------------------------ steps (spec C3, C4)

/** `uses:` actions that cannot change PATH (spec C3 b: a closed allowlist; every other `uses:` may). */
const PATH_SAFE_ACTIONS = new Set(['actions/checkout', 'actions/upload-artifact', 'actions/download-artifact', 'actions/github-script']);

function actionName(uses: string): string {
  const at = uses.indexOf('@');
  return (at < 0 ? uses : uses.slice(0, at)).trim().toLowerCase();
}

function isSafeChainAction(uses: string): boolean {
  const n = actionName(uses);
  return n === 'aikidosec/safe-chain' || n.startsWith('aikidosec/safe-chain/');
}

interface Unprotected {
  /** The file the install is in and its 1-based line. */
  file: string;
  line: number;
  command: string;
  /** Set when the install is inside a called composite: the line of the outermost `uses: ./<dir>` step. */
  via?: number;
  /** The line could not be mapped from the value back to the source: it is the value's first line. */
  approximate?: boolean;
}

interface WalkState {
  guarded: boolean;
  first: Unprotected | null;
}

interface LoadedYaml {
  doc: Document;
  lc: LineCounter;
  text: string;
  /** Every alias of the file → the node it stands for (one walk of the file, see aliasTable). */
  aliases: Map<unknown, unknown>;
}

class InstallGuardFailure extends Error {}

/** One scan may do this many units of work (a step, a command, a replayed composite) at most (review r1 P1). */
export const INSTALL_GUARD_MAX_WORK = 1_000_000;
/** One scan may take this long at most (review r1 P1: install_guard runs in-process, outside the per-scanner cap). */
export const INSTALL_GUARD_MAX_MS = 60_000;

export interface InstallGuardLimits {
  maxWork?: number;
  maxMs?: number;
}

/** What walking a composite did, kept so that the same composite in the same situation is not walked again. */
interface CompositeResult {
  guardedOut: boolean;
  /** The first unprotected install inside (without `via`), or null. */
  first: Unprotected | null;
  /** Every action file the walk reached (to tell whether the caller's stack changes the result). */
  reached: Set<string>;
  /** The files of `reached` that were on the caller's stack, sorted and joined. */
  onStack: string;
}

/** The scan of one target. Collects notes, counts files, caches parsed YAML and walk results, keeps the budget. */
class Scan {
  readonly notes: string[] = [];
  partial = false;
  private filesRead = 0;
  private readonly cache = new Map<string, LoadedYaml | null>();
  private work = 0;
  private ticks = 0;
  private readonly maxWork: number;
  private readonly deadline: number;
  /** (action file, guarded, conditional, depth) → the walks done (one per distinct on-stack set). */
  readonly composites = new Map<string, CompositeResult[]>();
  /** The `reached` sets of the composites being walked now (innermost last). */
  readonly reaching: Set<string>[] = [];
  /** A job's step list (the node, so `steps: *s` shared by many jobs is walked once) → its first unprotected install. */
  readonly jobSteps = new Map<unknown, Unprotected | null>();
  /** A `run:` scalar → its analysis (an aliased `run: *cmd` or step is lexed once). */
  readonly runs = new Map<unknown, RunAnalysis>();

  constructor(
    private readonly root: string,
    limits: InstallGuardLimits = {},
  ) {
    this.maxWork = limits.maxWork ?? INSTALL_GUARD_MAX_WORK;
    this.deadline = Date.now() + (limits.maxMs ?? INSTALL_GUARD_MAX_MS);
  }

  /** Counts `n` units of work; fails the scan when the budget or the time is used up (never a clean result). */
  tick(n = 1): void {
    this.work += n;
    if (this.work > this.maxWork) {
      throw new InstallGuardFailure(`more than ${this.maxWork} steps and commands to judge; refusing to report a partial scan as clean`);
    }
    if (++this.ticks % 1024 === 0 && Date.now() > this.deadline) this.overTime();
  }

  /** Checks the time now (also called before each file). */
  checkTime(): void {
    if (Date.now() > this.deadline) this.overTime();
  }

  private overTime(): never {
    throw new InstallGuardFailure('took longer than the time limit; refusing to report a partial scan as clean');
  }

  note(text: string): void {
    if (!this.notes.includes(text)) this.notes.push(text);
  }

  /** A file or a `uses: ./` target that may hold an install was not read: noted, and the run is partial (spec C6). */
  skipped(text: string): void {
    this.note(text);
    this.partial = true;
  }

  /**
   * lstat every segment of `rel` (no symlink, no special file is followed or read). Returns 'missing' when
   * a segment does not exist, 'skipped' when a segment is a symlink or not a regular file / directory
   * (named in a note), else the absolute path.
   */
  private resolveRegular(rel: string, wantDir: boolean, lenientLastLink = false): string | 'missing' | 'skipped' {
    const segs = rel.split('/').filter((s) => s !== '');
    let abs = this.root;
    for (let i = 0; i < segs.length; i++) {
      abs = join(abs, segs[i]!);
      const relHere = segs.slice(0, i + 1).join('/');
      let st;
      try {
        st = lstatSync(abs);
      } catch (e) {
        const code = (e as NodeJS.ErrnoException).code;
        if (code === 'ENOENT' || code === 'ENOTDIR') return 'missing';
        throw new InstallGuardFailure(`cannot read ${relHere}: ${(e as Error).message}`);
      }
      if (st.isSymbolicLink()) {
        // Under .github/actions only a link that can hold an action (a directory) makes the run partial;
        // others (a JS action's node_modules/.bin, …) are named only (review r2 P3, spec C1). The link
        // target is stat-ed to see if it is a directory, never read or walked.
        if (lenientLastLink && i === segs.length - 1 && !linkIsDir(abs)) {
          this.note(`${relHere}: symbolic link, not read`);
        } else {
          this.skipped(`${relHere}: symbolic link, not read`);
        }
        return 'skipped';
      }
      const last = i === segs.length - 1;
      const isDir = st.isDirectory();
      if (!last || wantDir) {
        if (!isDir) {
          if (!st.isFile()) this.skipped(`${relHere}: not a regular file or directory, not read`);
          return last ? 'skipped' : 'missing';
        }
        continue;
      }
      if (!st.isFile()) {
        if (!isDir) this.skipped(`${relHere}: not a regular file, not read`);
        return 'skipped';
      }
      if (st.size > INSTALL_GUARD_MAX_FILE_BYTES) {
        throw new InstallGuardFailure(`${relHere} is larger than ${INSTALL_GUARD_MAX_FILE_BYTES} bytes; refusing to report a clean scan`);
      }
    }
    return abs;
  }

  /** Lists a directory of the target (lstat-checked). Null when missing or skipped. */
  listDir(rel: string): string[] | null {
    const abs = this.resolveRegular(rel, true);
    if (abs === 'missing' || abs === 'skipped') return null;
    try {
      return readdirSync(abs).sort();
    } catch (e) {
      throw new InstallGuardFailure(`cannot read ${rel}: ${(e as Error).message}`);
    }
  }

  /** True when `rel` is a regular file (no symlink segment). Notes a skipped one. */
  isRegularFile(rel: string): boolean {
    const abs = this.resolveRegular(rel, false);
    return abs !== 'missing' && abs !== 'skipped';
  }

  /** True when `rel` is a real directory (no symlink segment). */
  isRealDir(rel: string): boolean {
    const abs = this.resolveRegular(rel, true);
    return abs !== 'missing' && abs !== 'skipped';
  }

  /**
   * Like isRealDir for an entry under `.github/actions` that is not named action.y(a)ml: a symlink there
   * makes the run partial only when it points to a directory (spec C1); other symlinks are only noted.
   */
  isRealDirUnderActions(rel: string): boolean {
    const abs = this.resolveRegular(rel, true, true);
    return abs !== 'missing' && abs !== 'skipped';
  }

  /** Reads and parses a YAML file. Null when missing, skipped or broken (broken: noted, partial). */
  load(rel: string): LoadedYaml | null {
    if (this.cache.has(rel)) return this.cache.get(rel)!;
    const abs = this.resolveRegular(rel, false);
    if (abs === 'missing' || abs === 'skipped') {
      this.cache.set(rel, null);
      return null;
    }
    this.filesRead++;
    if (this.filesRead > INSTALL_GUARD_MAX_FILES) {
      throw new InstallGuardFailure(`more than ${INSTALL_GUARD_MAX_FILES} workflow / action files; refusing to report a partial scan as clean`);
    }
    let text: string;
    try {
      text = readFileSync(abs, 'utf8');
    } catch (e) {
      throw new InstallGuardFailure(`cannot read ${rel}: ${(e as Error).message}`);
    }
    const lc = new LineCounter();
    const doc = parseDocument(text, { lineCounter: lc, prettyErrors: false });
    if (doc.errors.length > 0) {
      this.note(`${rel}: not valid YAML, not checked`);
      this.partial = true;
      this.cache.set(rel, null);
      return null;
    }
    const loaded = { doc, lc, text, aliases: aliasTable(doc) };
    this.cache.set(rel, loaded);
    this.checkTime();
    return loaded;
  }

  private readonly actionFiles = new Map<string, string | null>();

  /** The action file of `uses: ./<dir>` (action.yml, then action.yaml), relative to the target root. */
  actionFileOf(dir: string): string | null {
    const known = this.actionFiles.get(dir);
    if (known !== undefined) return known;
    let found: string | null = null;
    for (const name of ['action.yml', 'action.yaml']) {
      const rel = dir === '' ? name : `${dir}/${name}`;
      if (this.isRegularFile(rel)) {
        found = rel;
        break;
      }
    }
    this.actionFiles.set(dir, found);
    return found;
  }
}

/**
 * Every alias of `doc` → the node it stands for: the last node with that anchor before the alias, the same rule
 * as yaml's Alias.resolve. One walk of the document; Alias.resolve(doc) walks the whole document on every call,
 * so many aliases in one file would cost (aliases × file size) (review r1 P1).
 */
function aliasTable(doc: Document): Map<unknown, unknown> {
  const out = new Map<unknown, unknown>();
  const anchors = new Map<string, unknown>();
  visit(doc, {
    Node: (_key, node) => {
      if (isAlias(node)) {
        out.set(node, anchors.get(node.source));
        return;
      }
      const anchor = (node as { anchor?: string }).anchor;
      if (typeof anchor === 'string' && anchor !== '') anchors.set(anchor, node);
    },
  });
  return out;
}

function lineOf(lc: LineCounter, offset: number | undefined): number {
  return offset === undefined ? 1 : lc.linePos(offset).line;
}

const isSpace = (c: string) => c === ' ' || c === '\t' || c === '\n' || c === '\r';

/**
 * The 1-based file line of offset `off` of a `run:` scalar's value. Every style (`|`, `>`, plain, quoted) keeps
 * the value's non-space characters in the source in order, so they are walked side by side. Where they differ
 * (a quoted escape such as `\"` or `''`), the line is the value's first line and `approximate` is set.
 */
function runLine(loaded: LoadedYaml, node: Scalar, off: number): { line: number; approximate: boolean } {
  const range = node.range;
  const value = typeof node.value === 'string' ? node.value : '';
  if (!range) return { line: 1, approximate: true };
  const src = loaded.text;
  let p = range[0];
  if (node.type === 'BLOCK_LITERAL' || node.type === 'BLOCK_FOLDED') {
    const nl = src.indexOf('\n', p);
    p = nl < 0 ? range[1] : nl + 1; // after the `|` / `>` header line
  } else if (node.type === 'QUOTE_DOUBLE' || node.type === 'QUOTE_SINGLE') {
    p++;
  }
  const first = lineOf(loaded.lc, Math.min(p, Math.max(range[0], range[1] - 1)));
  const approx = { line: first, approximate: true };
  if (off < 0 || off >= value.length || isSpace(value[off]!)) return approx;
  for (let i = 0; i <= off; i++) {
    const ch = value[i]!;
    if (isSpace(ch)) continue;
    while (p < range[1] && isSpace(src[p]!)) p++;
    if (p >= range[1] || src[p] !== ch) return approx;
    if (i === off) return { line: lineOf(loaded.lc, p), approximate: false };
    p++;
  }
  return approx;
}

/** The node an alias (`*name`) stands for; anything else as it is. `<<` merge keys are not resolved (GitHub does not support them). */
function deref(loaded: LoadedYaml, node: unknown): unknown {
  return isAlias(node) ? loaded.aliases.get(node) : node;
}

/** The value of `key` in `map`, with an alias resolved (a scalar is returned as its node). */
function getNode(loaded: LoadedYaml, map: YAMLMap, key: string): unknown {
  return deref(loaded, map.get(key, true));
}

/** The string value of `key` in `map` (an alias resolved), or undefined. */
function getString(loaded: LoadedYaml, map: YAMLMap, key: string): string | undefined {
  const n = getNode(loaded, map, key);
  return isScalar(n) && typeof n.value === 'string' ? n.value : undefined;
}

function isConditional(loaded: LoadedYaml, step: YAMLMap): boolean {
  if (step.has('if')) return true;
  if (!step.has('continue-on-error')) return false;
  const n = getNode(loaded, step, 'continue-on-error');
  return !(isScalar(n) && n.value === false);
}

/** Normalizes the dir of `uses: ./<dir>`; null when it leaves the target root. */
function localActionDir(uses: string): string | null {
  const rest = uses.trim().slice(2);
  const norm = posix.normalize(rest === '' ? '.' : rest).replace(/\/+$/, '');
  if (norm === '..' || norm.startsWith('../') || posix.isAbsolute(norm)) return null;
  return norm === '.' ? '' : norm;
}

/** What a `run:` script does that matters to the guard, in order (the order of guard, PATH change and install matters). */
type RunEvent =
  | { kind: 'guard' }
  | { kind: 'path' }
  /** unguardedHere: called by a path (spec C3 c) or with `PATH=… ` in front of it (review r1 P2). */
  | { kind: 'install'; unguardedHere: boolean; text: string; offset: number };

interface RunAnalysis {
  events: RunEvent[];
  /** The script writes GITHUB_PATH / GITHUB_ENV (a PATH change for the later steps, spec C3 b). */
  writesEnv: boolean;
}

/** Lexes and classifies a `run:` script once (spec C2, C3). */
function analyzeRun(scan: Scan, text: string): RunAnalysis {
  const events: RunEvent[] = [];
  for (const l of logicalLines(text)) {
    scan.tick(l.commands.length);
    l.commands.forEach((outer, k) => {
      const outerKind = classifyCommand(outer).kind;
      // `bash -c "<script>"`: the script's commands are judged in its place (one level).
      const inner = outerKind === 'other' ? shellScriptCommands(outer) : null;
      for (const words of inner ?? [outer]) {
        const c = classifyCommand(words);
        if (c.kind === 'setup-ci') events.push({ kind: 'guard' });
        if (inner !== null && words.some((w) => w.includes('install-safe-chain.sh')) && words.includes('--ci')) events.push({ kind: 'guard' });
        const effect = pathEffect(words);
        if (c.kind === 'install') {
          events.push({ kind: 'install', unguardedHere: c.pathCalled || effect === 'this', text: c.text, offset: l.starts[k]! });
          continue;
        }
        if (effect === 'rest') events.push({ kind: 'path' });
      }
    });
    if (runsInstallScriptWithCi(l)) events.push({ kind: 'guard' });
  }
  return { events, writesEnv: /GITHUB_PATH|GITHUB_ENV/.test(text) };
}

function runAnalysisOf(scan: Scan, node: Scalar & { value: string }): RunAnalysis {
  const known = scan.runs.get(node);
  if (known !== undefined) return known;
  const a = analyzeRun(scan, node.value);
  scan.runs.set(node, a);
  return a;
}

/**
 * Walks `steps` in order and updates `state` (spec C3 b): a guard step (setup-ci / install-safe-chain.sh --ci /
 * aikidosec/safe-chain, with no `if:` and no `continue-on-error`) protects the later steps until a step that
 * may change PATH. A PATH change inside a `run:` (activate, `export PATH=`, `source`, a version manager) ends
 * the guard for the rest of that step and for the later steps (review r1 P2). `uses: ./<dir>` composites are
 * walked in place (spec C4).
 */
function walkSteps(
  scan: Scan,
  file: string,
  loaded: LoadedYaml,
  steps: unknown,
  state: WalkState,
  inheritedConditional: boolean,
  stack: readonly string[],
  depth: number,
  callerLine: number | null,
): void {
  const seq = deref(loaded, steps);
  if (!isSeq(seq)) return;
  for (const rawItem of seq.items) {
    scan.tick();
    const item = deref(loaded, rawItem);
    if (!isMap(item)) continue;
    const conditional = inheritedConditional || isConditional(loaded, item);
    const stepLine = lineOf(loaded.lc, item.range?.[0]);
    const usesRaw = getString(loaded, item, 'uses');
    if (usesRaw !== undefined && usesRaw.trim() !== '') {
      const uses = usesRaw.trim();
      if (uses.startsWith('./')) {
        expandLocal(scan, file, uses, state, conditional, stack, depth, callerLine ?? stepLine);
      } else if (isSafeChainAction(uses) && !conditional) {
        state.guarded = true;
      } else if (!PATH_SAFE_ACTIONS.has(actionName(uses))) {
        state.guarded = false;
      }
    }
    const runNode = getNode(loaded, item, 'run');
    if (!isScalar(runNode) || typeof runNode.value !== 'string') continue;
    const analysis = runAnalysisOf(scan, runNode as Scalar & { value: string });
    scan.tick(analysis.events.length);
    let setsGuard = false;
    let pathChanged = false;
    for (const ev of analysis.events) {
      if (ev.kind === 'guard') {
        setsGuard = true;
        continue;
      }
      if (ev.kind === 'path') {
        // A guard set earlier in this step is undone by a later PATH change of this step.
        pathChanged = true;
        setsGuard = false;
        continue;
      }
      const protectedHere = state.guarded && !pathChanged && !ev.unguardedHere;
      if (protectedHere || state.first !== null) continue;
      const at = runLine(loaded, runNode, ev.offset);
      state.first = { file, line: at.line, command: ev.text };
      if (at.approximate) state.first.approximate = true;
      if (callerLine !== null) state.first.via = callerLine;
    }
    // The guard counts from the next step on (a setup-ci in the same step does not protect it).
    if (setsGuard && !conditional) state.guarded = true;
    else if (analysis.writesEnv || pathChanged) state.guarded = false;
  }
}

/** The files of `reached` that are on `stack` (the only part of the caller's stack a composite's walk depends on). */
function onStackOf(reached: ReadonlySet<string>, stack: readonly string[]): string {
  return stack.filter((f) => reached.has(f)).sort().join('\n');
}

function applyComposite(state: WalkState, r: CompositeResult, callerLine: number): void {
  if (state.first === null && r.first !== null) state.first = { ...r.first, via: callerLine };
  state.guarded = r.guardedOut;
}

function expandLocal(
  scan: Scan,
  fromFile: string,
  uses: string,
  state: WalkState,
  conditional: boolean,
  stack: readonly string[],
  depth: number,
  callerLine: number,
): void {
  // A `uses: ./` target that is in the target tree but is not walked (a symlink or special file — marked by
  // resolveRegular —, a loop, too deep) makes the run partial (review r1 P3, spec C6): an install there is not
  // seen, so a prior finding must not read resolved. A target that is not in the tree at all (outside the root,
  // or made at run time by a checkout into a sub dir) is like an action of another repo (保証しないこと):
  // noted, and counted as a PATH change, but not partial — else such a repo could never have a clean run.
  const dir = localActionDir(uses);
  if (dir === null) {
    scan.note(`${fromFile}: ${uses} points outside the repository, not followed`);
    state.guarded = false;
    return;
  }
  const actionFile = scan.actionFileOf(dir);
  if (actionFile === null) {
    scan.note(`${fromFile}: ${uses} has no readable action.yml, not followed`);
    state.guarded = false;
    return;
  }
  for (const r of scan.reaching) r.add(actionFile);
  if (stack.includes(actionFile)) {
    scan.skipped(`${fromFile}: ${uses} calls itself in a loop (${[...stack, actionFile].join(' -> ')}), stopped there`);
    state.guarded = false;
    return;
  }
  // `depth` counts the composites already expanded from the job (or the standalone composite) being judged.
  if (depth >= INSTALL_GUARD_MAX_DEPTH) {
    scan.skipped(`${fromFile}: ${uses} is nested more than ${INSTALL_GUARD_MAX_DEPTH} levels deep, not followed`);
    state.guarded = false;
    return;
  }
  // The walk of a composite depends only on these, and on which of the files it reaches are on the caller's
  // stack (the loop check). The same composite in the same situation is not walked again (review r1 P1).
  const key = `${actionFile}\0${state.guarded}\0${conditional}\0${depth}`;
  const done = scan.composites.get(key) ?? [];
  const hit = done.find((r) => r.onStack === onStackOf(r.reached, stack));
  if (hit !== undefined) {
    scan.tick();
    for (const r of scan.reaching) for (const f of hit.reached) r.add(f);
    applyComposite(state, hit, callerLine);
    return;
  }
  const loaded = scan.load(actionFile);
  const steps = loaded === null ? undefined : compositeSteps(loaded);
  if (loaded === null || steps === undefined) {
    // Not readable, or a JavaScript / Docker action: it may change PATH, and its inside is not ours to read.
    state.guarded = false;
    return;
  }
  const reached = new Set<string>([actionFile]);
  const sub: WalkState = { guarded: state.guarded, first: null };
  scan.reaching.push(reached);
  try {
    // Installs found inside are reported at the outermost caller's `uses:` line.
    walkSteps(scan, actionFile, loaded, steps, sub, conditional, [...stack, actionFile], depth + 1, callerLine);
  } finally {
    scan.reaching.pop();
  }
  for (const r of scan.reaching) for (const f of reached) r.add(f);
  let first: Unprotected | null = null;
  if (sub.first !== null) {
    const { via: _via, ...rest } = sub.first;
    first = rest;
  }
  const result: CompositeResult = { guardedOut: sub.guarded, first, reached, onStack: onStackOf(reached, stack) };
  done.push(result);
  scan.composites.set(key, done);
  applyComposite(state, result, callerLine);
}

function compositeSteps(loaded: LoadedYaml): unknown {
  const doc = loaded.doc;
  const runs = deref(loaded, doc.get('runs', true));
  if (!isMap(runs)) return undefined;
  const using = getString(loaded, runs, 'using');
  if (using === undefined || using.trim().toLowerCase() !== 'composite') return undefined;
  return getNode(loaded, runs, 'steps');
}

// ------------------------------------------------------------------ the scan (spec C1, C5, C6)

/** One finding: one per job (a standalone composite: one per file). */
export interface InstallGuardHit {
  /** The workflow or composite action file, relative to the target root. */
  path: string;
  /** The job id; null for a standalone composite action. */
  job: string | null;
  /** The line in `path`: the install, or the `uses: ./<dir>` step whose composite holds it. */
  line: number;
  command: string;
  /** Where the install itself is (differs from path/line when it is inside a called composite). */
  at: { path: string; line: number };
  /** Set when the install's line could not be mapped exactly (the value's first line is given). */
  approximate?: boolean;
}

export interface InstallGuardReport {
  findings: InstallGuardHit[];
  notes: string[];
  partial: boolean;
  /** Workflow and composite files judged (0 => "nothing to check"). */
  units: number;
}

function hitOf(path: string, job: string | null, first: Unprotected): InstallGuardHit {
  const line = first.file === path ? first.line : (first.via ?? first.line);
  const hit: InstallGuardHit = { path, job, line, command: first.command, at: { path: first.file, line: first.line } };
  if (first.approximate) hit.approximate = true;
  return hit;
}

/** True when the symlink at `abs` points to a directory (stat only: nothing is read or walked). A broken link is not. */
function linkIsDir(abs: string): boolean {
  try {
    return statSync(abs).isDirectory();
  } catch {
    return false;
  }
}

/** Lists `.github/actions/**` action files (no symlink followed). */
function listActionFiles(scan: Scan, rel: string, out: string[], depth = 0): void {
  if (depth > 20) {
    scan.skipped(`${rel}: more than 20 directories deep, not read`);
    return;
  }
  const names = scan.listDir(rel);
  if (names === null) return;
  for (const name of names) {
    scan.tick();
    const child = `${rel}/${name}`;
    if (/^action\.ya?ml$/i.test(name)) {
      if (scan.isRegularFile(child)) out.push(child);
      continue;
    }
    if (scan.isRealDirUnderActions(child)) listActionFiles(scan, child, out, depth + 1);
  }
}

/** The whole scan of `root`. Throws InstallGuardFailure (as Error) when the target cannot be judged. */
export function scanInstallGuard(root: string, limits: InstallGuardLimits = {}): InstallGuardReport {
  const scan = new Scan(root, limits);
  const findings: InstallGuardHit[] = [];
  let units = 0;

  const workflows: string[] = [];
  if (scan.isRealDir('.github')) {
    const names = scan.listDir('.github/workflows');
    for (const name of names ?? []) {
      if (!/\.ya?ml$/i.test(name)) continue;
      const rel = `.github/workflows/${name}`;
      if (scan.isRegularFile(rel)) workflows.push(rel);
    }
  }
  for (const wf of workflows) {
    const loaded = scan.load(wf);
    if (loaded === null) continue;
    units++;
    const jobs = deref(loaded, loaded.doc.get('jobs', true));
    if (!isMap(jobs)) continue;
    for (const pair of jobs.items) {
      const jobId = isScalar(pair.key) ? String(pair.key.value) : String(pair.key);
      const job = deref(loaded, pair.value);
      if (!isMap(job)) continue;
      scan.tick();
      // A job's walk depends only on its step list: one list shared by many jobs (`steps: *s`) is walked once.
      const steps = getNode(loaded, job, 'steps');
      let first: Unprotected | null;
      if (isSeq(steps) && scan.jobSteps.has(steps)) {
        first = scan.jobSteps.get(steps)!;
      } else {
        const state: WalkState = { guarded: false, first: null };
        walkSteps(scan, wf, loaded, steps, state, false, [], 0, null);
        first = state.first;
        if (isSeq(steps)) scan.jobSteps.set(steps, first);
      }
      if (first !== null) findings.push(hitOf(wf, jobId, first));
    }
  }

  const actions: string[] = [];
  for (const name of ['action.yml', 'action.yaml']) if (scan.isRegularFile(name)) actions.push(name);
  if (scan.isRealDir('.github') && scan.isRealDir('.github/actions')) listActionFiles(scan, '.github/actions', actions);
  for (const file of actions) {
    const loaded = scan.load(file);
    if (loaded === null) continue;
    const steps = compositeSteps(loaded);
    if (steps === undefined) continue;
    units++;
    const state: WalkState = { guarded: false, first: null };
    walkSteps(scan, file, loaded, steps, state, false, [file], 0, null);
    if (state.first !== null) findings.push(hitOf(file, null, state.first));
  }

  if (units === 0 && !scan.partial) scan.note(INSTALL_GUARD_NOTHING_NOTE);
  return { findings, notes: scan.notes, partial: scan.partial, units };
}

const NOTE_MAX = 1500;

/**
 * The in-process run (exec.ts): never throws. The caller has already refused an unreadable or empty target.
 * raw is the JSON the adapter (adapters/install-guard.ts) reads.
 */
export function runInstallGuard(root: string, limits: InstallGuardLimits = {}): ScanExecResult {
  let report: InstallGuardReport;
  try {
    report = scanInstallGuard(root, limits);
  } catch (e) {
    const detail = e instanceof Error ? e.message : String(e);
    return { scanner: 'install_guard', ok: false, failedReason: `install_guard: ${detail}` };
  }
  const result: ScanExecResult = { scanner: 'install_guard', ok: true, raw: JSON.stringify({ findings: report.findings }) };
  if (report.notes.length > 0) {
    const note = report.notes.join('; ');
    result.note = note.length > NOTE_MAX ? `${note.slice(0, NOTE_MAX)}…` : note;
  }
  if (report.partial) result.partial = true;
  return result;
}

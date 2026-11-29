// Language detection of the "Add project" wizard (docs/specs/admin-ui-min.md §3.7). It reads names and
// manifest file names only: no file of the repository is opened, parsed or run. Symlinks are not
// followed, the walk stops at `maxEntries`, and dependency/build folders are skipped. The result is a
// suggestion the user confirms (§2.2).
import { lstatSync, readdirSync } from 'node:fs';
import { join, posix } from 'node:path';

/** Language ids of the mock (docs/mocks/admin-ui/app.js LANGUAGES). */
export const LANGUAGE_IDS = [
  'javascript', 'typescript', 'php', 'python', 'java', 'go', 'terraform', 'ruby', 'csharp', 'kotlin', 'rust',
] as const;
export type LanguageId = (typeof LANGUAGE_IDS)[number];

export interface DetectedComponent {
  /** A suggested name: the folder name, or `app` for the root. */
  name: string;
  /** Folder relative to the source root, `.` for the root, `/`-separated. */
  path: string;
  languages: LanguageId[];
  /** The manifest the component was found from (relative path), or null when only extensions were seen. */
  fromManifest: string | null;
}

export interface DetectionResult {
  components: DetectedComponent[];
  /** True when the walk stopped at `maxEntries`: the result may miss parts of the tree. */
  truncated: boolean;
}

export const DETECT_SKIP_DIRS: ReadonlySet<string> = new Set(['.git', 'node_modules', 'vendor', 'dist', 'build']);

/** Manifests that start a component, and the language each one implies. */
const MANIFESTS: Readonly<Record<string, LanguageId>> = {
  'package.json': 'javascript',
  'go.mod': 'go',
  'pyproject.toml': 'python',
  'requirements.txt': 'python',
  Gemfile: 'ruby',
  'pom.xml': 'java',
  'build.gradle': 'java',
  'build.gradle.kts': 'kotlin',
  'Cargo.toml': 'rust',
  'composer.json': 'php',
};

/** Files that add a language to the component they are in, without starting one. */
const HINTS: Readonly<Record<string, LanguageId>> = { 'tsconfig.json': 'typescript' };

const EXTENSIONS: Readonly<Record<string, LanguageId>> = {
  '.js': 'javascript', '.mjs': 'javascript', '.cjs': 'javascript', '.jsx': 'javascript',
  '.ts': 'typescript', '.tsx': 'typescript', '.mts': 'typescript', '.cts': 'typescript',
  '.py': 'python',
  '.go': 'go',
  '.java': 'java',
  '.kt': 'kotlin', '.kts': 'kotlin',
  '.rb': 'ruby',
  '.php': 'php',
  '.cs': 'csharp',
  '.rs': 'rust',
  '.tf': 'terraform',
};

function manifestLanguage(name: string): LanguageId | null {
  if (Object.prototype.hasOwnProperty.call(MANIFESTS, name)) return MANIFESTS[name]!;
  if (name.endsWith('.csproj')) return 'csharp';
  return null;
}

function extLanguage(name: string): LanguageId | null {
  const dot = name.lastIndexOf('.');
  if (dot <= 0) return null;
  const ext = name.slice(dot).toLowerCase();
  return Object.prototype.hasOwnProperty.call(EXTENSIONS, ext) ? EXTENSIONS[ext]! : null;
}

interface Folder {
  manifests: string[];
  langs: Set<LanguageId>;
}

/**
 * Walks `dir` and returns one component per folder that holds a language manifest (package.json,
 * go.mod, pyproject.toml, requirements.txt, Gemfile, pom.xml, build.gradle, Cargo.toml, composer.json,
 * *.csproj). Every file whose extension names a language adds it to the nearest component above it;
 * files above every component (or a tree with no manifest) give a root component `app` with
 * `fromManifest: null`. Infrastructure files (*.tf) count as the language `terraform`.
 */
export function detectLanguages(dir: string, maxEntries = 20000): DetectionResult {
  const folders = new Map<string, Folder>();
  const folder = (rel: string): Folder => {
    let f = folders.get(rel);
    if (!f) {
      f = { manifests: [], langs: new Set() };
      folders.set(rel, f);
    }
    return f;
  };
  let seen = 0;
  let truncated = false;
  const walk = (abs: string, rel: string): void => {
    if (truncated) return;
    let names: string[];
    try {
      names = readdirSync(abs);
    } catch {
      return;
    }
    names.sort();
    for (const name of names) {
      if (++seen > maxEntries) {
        truncated = true;
        return;
      }
      const p = join(abs, name);
      let st;
      try {
        st = lstatSync(p); // a symlink is never followed (no walking out of the tree, no loops)
      } catch {
        continue;
      }
      if (st.isDirectory()) {
        if (!DETECT_SKIP_DIRS.has(name)) walk(p, rel === '.' ? name : posix.join(rel, name));
        continue;
      }
      if (!st.isFile()) continue;
      const m = manifestLanguage(name);
      if (m) {
        const f = folder(rel);
        f.manifests.push(rel === '.' ? name : posix.join(rel, name));
        f.langs.add(m);
        continue;
      }
      const hint = Object.prototype.hasOwnProperty.call(HINTS, name) ? HINTS[name]! : null;
      const lang = hint ?? extLanguage(name);
      if (lang) folder(rel).langs.add(lang);
    }
  };
  walk(dir, '.');

  const roots = [...folders.entries()].filter(([, f]) => f.manifests.length > 0).map(([rel]) => rel);
  /** The deepest component folder that holds `rel`, or null. */
  const owner = (rel: string): string | null => {
    let best: string | null = null;
    for (const r of roots) {
      const inside = r === '.' || rel === r || rel.startsWith(r + '/');
      if (!inside) continue;
      if (best === null || best === '.' || (r !== '.' && r.length > best.length)) best = r;
    }
    return best;
  };
  const langsOf = new Map<string, Set<LanguageId>>();
  for (const r of roots) langsOf.set(r, new Set());
  let loose: Set<LanguageId> | null = null;
  for (const [rel, f] of folders) {
    const o = owner(rel);
    const target = o === null ? (loose ??= new Set()) : langsOf.get(o)!;
    for (const l of f.langs) target.add(l);
  }

  const order = (s: Set<LanguageId>): LanguageId[] => LANGUAGE_IDS.filter((l) => s.has(l));
  const components: DetectedComponent[] = roots
    .sort((a, b) => (a === '.' ? -1 : b === '.' ? 1 : a.localeCompare(b)))
    .map((r) => ({
      name: r === '.' ? 'app' : posix.basename(r),
      path: r,
      languages: order(langsOf.get(r)!),
      fromManifest: folders.get(r)!.manifests[0] ?? null,
    }));
  if (loose && (loose as Set<LanguageId>).size > 0) {
    components.unshift({ name: 'app', path: '.', languages: order(loose), fromManifest: null });
  }
  // Two folders with the same base name (a/api, b/api) get distinct names.
  const used = new Set<string>();
  for (const c of components) {
    let n = c.name;
    for (let i = 2; used.has(n); i++) n = `${c.name}-${i}`;
    c.name = n;
    used.add(n);
  }
  return { components, truncated };
}

import { readdir, readFile, stat } from 'node:fs/promises';
import { join, relative, sep } from 'node:path';
import type { ProjectProfile, ScannedFile, SkippedFile } from './types.js';

export interface DiscoveryResult {
  project: ProjectProfile;
  files: ScannedFile[];
  skipped: SkippedFile[];
  /**
   * Scannable files the user deliberately excluded via `.saglitzsecureignore`
   * or `--exclude`. Kept separate from `skipped`: one is the user's decision,
   * the other is a limit of the tool itself.
   */
  excluded: { count: number; patterns: string[] };
}

const ALWAYS_EXCLUDED = new Set([
  'node_modules', '.git', 'dist', 'build', '.next', '.build', '.turbo',
  'Pods', 'DerivedData', 'coverage', 'vendor', '.saglitzsecure', '.svelte-kit',
]);

const SCANNED_EXTENSIONS = new Set([
  '.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.json', '.yml', '.yaml',
  '.toml', '.plist', '.entitlements', '.swift', '.html', '.pem', '.p12', '.key',
]);

const SCANNED_FILENAMES = new Set([
  '_headers', 'Dockerfile', '.npmrc', '.gitignore', 'Procfile',
]);

/**
 * The deliberate limits of this discovery layer. They are written straight into
 * the coverage statement in the report (spec §9): the user should learn what the
 * tool cannot see while reading the report, not by going and reading the source.
 */
export const DISCOVERY_LIMITATIONS: readonly string[] = [
  'Symbolic links are not followed.',
  '`.gitignore` support is approximate: comments, negation (`!`), the trailing directory slash (`/`) and the `*`/`**` wildcards are handled; nested `.gitignore` files and `.git/info/exclude` are not read.',
  'Binary files are not read.',
  `Only these extensions are read: ${[...SCANNED_EXTENSIONS].sort().join(', ')}. Sources in other languages such as Python, Go, Ruby, PHP or Java are not examined at all in this release — the absence of findings does not mean those files are clean.`,
];

const DEFAULT_MAX_FILE_BYTES = 512_000;

export interface IgnoreRule {
  negated: boolean;
  dirOnly: boolean;
  re: RegExp;
}

export function parseGitignore(content: string): IgnoreRule[] {
  const rules: IgnoreRule[] = [];
  for (const raw of content.split('\n')) {
    const line = raw.replace(/\r$/, '').trim();
    if (line === '' || line.startsWith('#')) continue;

    let pattern = line;
    const negated = pattern.startsWith('!');
    if (negated) pattern = pattern.slice(1);

    const dirOnly = pattern.endsWith('/');
    if (dirOnly) pattern = pattern.slice(0, -1);

    // A pattern containing a slash is anchored to the root; one without a
    // slash matches at any depth. That is git's rule.
    const anchored = pattern.includes('/');
    if (pattern.startsWith('/')) pattern = pattern.slice(1);

    rules.push({ negated, dirOnly, re: globToRegExp(pattern, anchored) });
  }
  return rules;
}

function globToRegExp(pattern: string, anchored: boolean): RegExp {
  let out = '';
  for (let i = 0; i < pattern.length; i += 1) {
    const c = pattern[i]!;
    if (c === '*') {
      if (pattern[i + 1] === '*') {
        i += 1;
        if (pattern[i + 1] === '/') {
          // `**/` means zero or more WHOLE path segments. Writing an
          // unbounded `.*` would make the pattern `**/foo` match `xfoo` too —
          // the file would be excluded silently, not even landing in `skipped`.
          i += 1;
          out += '(?:.*/)?';
        } else {
          // A trailing `**` (e.g. `a/**`): everything that remains.
          out += '.*';
        }
      } else {
        out += '[^/]*';
      }
    } else if (c === '?') {
      out += '[^/]';
    } else if ('.+^${}()|[]\\'.includes(c)) {
      out += `\\${c}`;
    } else {
      out += c;
    }
  }
  return new RegExp(anchored ? `^${out}$` : `(^|/)${out}$`);
}

/** Same order as git: the last matching rule wins, negation included. */
export function isIgnored(relPath: string, isDir: boolean, rules: readonly IgnoreRule[]): boolean {
  let ignored = false;
  for (const rule of rules) {
    if (rule.dirOnly && !isDir) continue;
    if (rule.re.test(relPath)) ignored = !rule.negated;
  }
  return ignored;
}

/**
 * The config-file prefix each framework is recognised by, and the name that goes
 * into `ProjectProfile.framework`.
 *
 * This is a table rather than a chain of `if`s for one reason: `DETECTED_FRAMEWORKS`
 * below is derived FROM it. Anything downstream that has to enumerate the framework
 * names this layer can produce — the knowledge base's idiom markers, say — reads that
 * derived list, so a framework added here cannot be missing there, and a name that
 * appears there but is never produced here cannot exist.
 */
const FRAMEWORK_MARKERS: ReadonlyArray<{ prefix: string; framework: string }> = [
  { prefix: 'next.config.', framework: 'next' },
  { prefix: 'vite.config.', framework: 'vite' },
  { prefix: 'nuxt.config.', framework: 'nuxt' },
  { prefix: 'svelte.config.', framework: 'sveltekit' },
  { prefix: 'astro.config.', framework: 'astro' },
];

/** Every value `detectProject` can put into `ProjectProfile.framework`. Derived, not restated. */
export const DETECTED_FRAMEWORKS: readonly string[] =
  FRAMEWORK_MARKERS.map((m) => m.framework).sort();

export function detectProject(root: string, allPaths: readonly string[]): ProjectProfile {
  const kinds = new Set<'web' | 'apple'>();
  const framework = new Set<string>();
  let packageManager: ProjectProfile['packageManager'];

  for (const path of allPaths) {
    const base = path.split('/').pop() ?? '';

    if (base === 'package.json') kinds.add('web');
    for (const marker of FRAMEWORK_MARKERS) {
      if (base.startsWith(marker.prefix)) { kinds.add('web'); framework.add(marker.framework); }
    }

    if (base.endsWith('.xcodeproj') || base.endsWith('.xcworkspace')) kinds.add('apple');
    if (base === 'Package.swift' || base === 'Info.plist') kinds.add('apple');
    if (base.endsWith('.swift') || base.endsWith('.entitlements')) kinds.add('apple');

    if (base === 'package-lock.json') packageManager = 'npm';
    if (base === 'pnpm-lock.yaml') packageManager = 'pnpm';
    if (base === 'yarn.lock') packageManager = 'yarn';
    if (base === 'bun.lockb' || base === 'bun.lock') packageManager = 'bun';
  }

  const profile: ProjectProfile = {
    root,
    kinds: [...kinds].sort(),
    framework: [...framework].sort(),
  };
  if (packageManager !== undefined) profile.packageManager = packageManager;
  return profile;
}

function isScannedFile(name: string): boolean {
  if (name.startsWith('.env')) return true;
  if (SCANNED_FILENAMES.has(name)) return true;
  const dot = name.lastIndexOf('.');
  return dot > 0 && SCANNED_EXTENSIONS.has(name.slice(dot));
}

const IGNORE_FILENAME = '.saglitzsecureignore';

/**
 * Repeats `parseGitignore`'s comment/blank-line stripping, but does not touch
 * the matching logic (glob → regex) — that stays in one place, inside
 * `globToRegExp`. The point here is only to recover the raw pattern text to show
 * back to the user (spec: "a pattern that matches nothing still stays in
 * `patterns`").
 */
function rawPatterns(content: string): string[] {
  const patterns: string[] = [];
  for (const raw of content.split('\n')) {
    const line = raw.replace(/\r$/, '').trim();
    if (line === '' || line.startsWith('#')) continue;
    patterns.push(line);
  }
  return patterns;
}

async function readExcludeRules(
  root: string,
  exclude: readonly string[] | undefined,
): Promise<{ rules: IgnoreRule[]; patterns: string[] }> {
  let rules: IgnoreRule[] = [];
  const patterns: string[] = [];

  try {
    const content = await readFile(join(root, IGNORE_FILENAME), 'utf8');
    rules = rules.concat(parseGitignore(content));
    patterns.push(...rawPatterns(content));
  } catch (error) {
    // The file being absent is the expected case. Any other read error means
    // the scope the user asked for is UNKNOWN — rather than assume a scope, fail
    // loudly; silently scanning a different scope is precisely what this feature
    // exists to prevent.
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') {
      throw new Error(
        `Could not read \`${IGNORE_FILENAME}\`: ${error instanceof Error ? error.message : String(error)}. ` +
          'The scan was stopped rather than run over a scope you did not ask for: this file ' +
          'decides what is left out, so scanning without it would silently cover a different ' +
          'set of files. Fix the file\'s permissions, or delete it if you no longer want those ' +
          'exclusions, then scan again.',
      );
    }
  }

  for (const pattern of exclude ?? []) {
    const trimmed = pattern.trim();
    if (trimmed === '') continue;
    rules = rules.concat(parseGitignore(`${trimmed}\n`));
    patterns.push(trimmed);
  }

  // The same pattern may have come from both sources; count it once rather
  // than repeating it in the coverage statement.
  return { rules, patterns: [...new Set(patterns)] };
}

export async function discover(
  root: string,
  opts: { maxFileBytes?: number; exclude?: readonly string[] } = {},
): Promise<DiscoveryResult> {
  const maxFileBytes = opts.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;

  let ignoreRules: IgnoreRule[] = [];
  try {
    ignoreRules = parseGitignore(await readFile(join(root, '.gitignore'), 'utf8'));
  } catch {
    // With no .gitignore, the default exclusions are enough.
  }

  const { rules: excludeRules, patterns: excludedPatterns } =
    await readExcludeRules(root, opts.exclude);

  const files: ScannedFile[] = [];
  const skipped: SkippedFile[] = [];
  const allPaths: string[] = [];
  let excludedCount = 0;

  async function walk(dir: string, parentExcluded: boolean): Promise<void> {
    const entries = await readdir(dir, { withFileTypes: true });
    for (const entry of entries) {
      const full = join(dir, entry.name);
      const rel = relative(root, full).split(sep).join('/');
      allPaths.push(rel);

      const isDir = entry.isDirectory();
      // A path the user excluded by their own choice — either its parent was
      // already excluded (parentExcluded) or it matches an
      // --exclude/.saglitzsecureignore pattern. Kept entirely separate from
      // `.gitignore`: one is the user's deliberate decision, the other is the
      // tool's silent default.
      const excludedHere = parentExcluded || isIgnored(rel, isDir, excludeRules);

      if (entry.isSymbolicLink()) {
        if (!excludedHere) skipped.push({ path: rel, reason: 'Symbolic link — not followed.' });
        continue;
      }

      if (ALWAYS_EXCLUDED.has(entry.name) || isIgnored(rel, isDir, ignoreRules)) continue;

      if (isDir) {
        // .xcodeproj is a directory, but its contents are not source; its
        // presence was already recorded in allPaths for project detection.
        if (entry.name.endsWith('.xcodeproj') || entry.name.endsWith('.xcworkspace')) continue;
        try {
          await walk(full, excludedHere);
        } catch (error) {
          // A single unreadable directory (EACCES, ELOOP, ...) must not bring
          // the whole scan down — "no silent loss" applies here too. An excluded
          // directory is already out of scope, so failing to read it is not
          // something to report separately.
          if (!excludedHere) {
            skipped.push({
              path: rel,
              reason: `Could not read directory: ${error instanceof Error ? error.message : String(error)}`,
            });
          }
        }
        continue;
      }

      if (!entry.isFile()) {
        if (!excludedHere) {
          skipped.push({
            path: rel,
            reason: 'Not a regular file (socket, FIFO or device node) — not read.',
          });
        }
        continue;
      }

      if (!isScannedFile(entry.name)) continue;

      if (excludedHere) {
        // A scannable file, but the user deliberately excluded it. It never
        // lands in `skipped` — these are two different categories.
        excludedCount += 1;
        continue;
      }

      try {
        const info = await stat(full);
        if (info.size > maxFileBytes) {
          skipped.push({
            path: rel,
            reason:
              `File exceeds the size limit (${info.size} > ${maxFileBytes} bytes), so it was ` +
              'not read and no rule ran over it. Raise `maxFileBytes` to include it.',
          });
          continue;
        }

        const buffer = await readFile(full);
        if (buffer.includes(0)) {
          skipped.push({ path: rel, reason: 'Binary file — not read.' });
          continue;
        }

        files.push({ path: rel, source: buffer.toString('utf8') });
      } catch (error) {
        // stat/readFile can fail for reasons such as EACCES; the file still
        // lands in skipped rather than disappearing silently.
        skipped.push({
          path: rel,
          reason: `Could not read: ${error instanceof Error ? error.message : String(error)}`,
        });
      }
    }
  }

  try {
    await walk(root, false);
  } catch (error) {
    throw new Error(
      `Discovery failed: could not scan ${root} — ${error instanceof Error ? error.message : String(error)}`,
    );
  }

  return {
    project: detectProject(root, allPaths),
    files,
    skipped,
    excluded: { count: excludedCount, patterns: excludedPatterns },
  };
}

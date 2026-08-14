import { readdir, readFile, stat } from 'node:fs/promises';
import { join, relative, sep } from 'node:path';
import type { ProjectProfile, ScannedFile, SkippedFile } from './types.js';

export interface DiscoveryResult {
  project: ProjectProfile;
  files: ScannedFile[];
  skipped: SkippedFile[];
}

/**
 * Bu keşif katmanının bilinçli sınırları. Rapordaki kapsama beyanına
 * doğrudan yazılırlar (spec §9): aracın neyi göremediğini kullanıcı
 * raporu okurken bilmelidir, kaynak koda bakarak keşfetmemelidir.
 */
export const DISCOVERY_LIMITATIONS: readonly string[] = [
  'Sembolik bağlantılar izlenmez.',
  '`.gitignore` desteği yaklaşıktır: yorumlar, olumsuzlama (`!`), dizin eki (`/`) ve `*`/`**` joker karakterleri işlenir; iç içe `.gitignore` dosyaları ve `.git/info/exclude` okunmaz.',
  'İkili dosyalar okunmaz.',
];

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

    // Bir eğik çizgi içeren desen köke sabitlenir; içermeyen desen her
    // derinlikte eşleşir. git'in kuralı budur.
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
        out += '.*';
        i += 1;
        if (pattern[i + 1] === '/') i += 1;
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

/** git ile aynı sıra: son eşleşen kural kazanır, olumsuzlama dahil. */
export function isIgnored(relPath: string, isDir: boolean, rules: readonly IgnoreRule[]): boolean {
  let ignored = false;
  for (const rule of rules) {
    if (rule.dirOnly && !isDir) continue;
    if (rule.re.test(relPath)) ignored = !rule.negated;
  }
  return ignored;
}

export function detectProject(root: string, allPaths: readonly string[]): ProjectProfile {
  const kinds = new Set<'web' | 'apple'>();
  const framework = new Set<string>();
  let packageManager: ProjectProfile['packageManager'];

  for (const path of allPaths) {
    const base = path.split('/').pop() ?? '';

    if (base === 'package.json') kinds.add('web');
    if (base.startsWith('next.config.')) { kinds.add('web'); framework.add('next'); }
    if (base.startsWith('vite.config.')) { kinds.add('web'); framework.add('vite'); }
    if (base.startsWith('nuxt.config.')) { kinds.add('web'); framework.add('nuxt'); }
    if (base.startsWith('svelte.config.')) { kinds.add('web'); framework.add('sveltekit'); }
    if (base.startsWith('astro.config.')) { kinds.add('web'); framework.add('astro'); }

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

export async function discover(
  root: string,
  opts: { maxFileBytes?: number } = {},
): Promise<DiscoveryResult> {
  const maxFileBytes = opts.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;

  let ignoreRules: IgnoreRule[] = [];
  try {
    ignoreRules = parseGitignore(await readFile(join(root, '.gitignore'), 'utf8'));
  } catch {
    // .gitignore yoksa varsayılan dışlamalar yeterlidir.
  }

  const files: ScannedFile[] = [];
  const skipped: SkippedFile[] = [];
  const allPaths: string[] = [];

  async function walk(dir: string): Promise<void> {
    const entries = await readdir(dir, { withFileTypes: true });
    for (const entry of entries) {
      const full = join(dir, entry.name);
      const rel = relative(root, full).split(sep).join('/');
      allPaths.push(rel);

      if (entry.isSymbolicLink()) {
        skipped.push({ path: rel, reason: 'Sembolik bağlantı — izlenmez.' });
        continue;
      }

      const isDir = entry.isDirectory();
      if (ALWAYS_EXCLUDED.has(entry.name) || isIgnored(rel, isDir, ignoreRules)) continue;

      if (isDir) {
        // .xcodeproj bir dizindir ama içeriği kaynak değildir; varlığı
        // proje tespiti için allPaths'e zaten yazıldı.
        if (entry.name.endsWith('.xcodeproj') || entry.name.endsWith('.xcworkspace')) continue;
        await walk(full);
        continue;
      }

      if (!entry.isFile() || !isScannedFile(entry.name)) continue;

      const info = await stat(full);
      if (info.size > maxFileBytes) {
        skipped.push({
          path: rel,
          reason: `Dosya boyut sınırını aşıyor (${info.size} > ${maxFileBytes} bayt).`,
        });
        continue;
      }

      const buffer = await readFile(full);
      if (buffer.includes(0)) {
        skipped.push({ path: rel, reason: 'İkili dosya — okunmadı.' });
        continue;
      }

      files.push({ path: rel, source: buffer.toString('utf8') });
    }
  }

  await walk(root);

  return { project: detectProject(root, allPaths), files, skipped };
}

import { readdir, readFile, stat } from 'node:fs/promises';
import { join, relative, sep } from 'node:path';
import type { ProjectProfile, ScannedFile, SkippedFile } from './types.js';

export interface DiscoveryResult {
  project: ProjectProfile;
  files: ScannedFile[];
  skipped: SkippedFile[];
  /**
   * Kullanıcının `.saglitzsecureignore` veya `--exclude` ile bilinçli olarak
   * dışladığı, taranmaya uygun dosyalar. `skipped`'dan ayrıdır: biri
   * kullanıcının kararı, diğeri aracın kendi sınırıdır.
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
 * Bu keşif katmanının bilinçli sınırları. Rapordaki kapsama beyanına
 * doğrudan yazılırlar (spec §9): aracın neyi göremediğini kullanıcı
 * raporu okurken bilmelidir, kaynak koda bakarak keşfetmemelidir.
 */
export const DISCOVERY_LIMITATIONS: readonly string[] = [
  'Sembolik bağlantılar izlenmez.',
  '`.gitignore` desteği yaklaşıktır: yorumlar, olumsuzlama (`!`), dizin eki (`/`) ve `*`/`**` joker karakterleri işlenir; iç içe `.gitignore` dosyaları ve `.git/info/exclude` okunmaz.',
  'İkili dosyalar okunmaz.',
  `Yalnızca şu uzantılar okunur: ${[...SCANNED_EXTENSIONS].sort().join(', ')}. Python, Go, Ruby, PHP, Java gibi diğer dillerdeki kaynaklar bu sürümde hiç incelenmez — bulgu çıkmaması o dosyaların temiz olduğu anlamına gelmez.`,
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
        i += 1;
        if (pattern[i + 1] === '/') {
          // `**/` sıfır veya daha fazla TAM yol parçası demektir. Sınırsız bir
          // `.*` yazmak `**/foo` desenini `xfoo` ile de eşleştirir — dosya
          // sessizce dışlanır ve `skipped`'a bile düşmez.
          i += 1;
          out += '(?:.*/)?';
        } else {
          // Desen sonundaki `**` (ör. `a/**`): geri kalan her şey.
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

const IGNORE_FILENAME = '.saglitzsecureignore';

/**
 * `parseGitignore`'ın yorum/boş satır ayıklama kuralını tekrar eder, ama
 * eşleştirme mantığına (glob → regex) dokunmaz — o tek yerde, `globToRegExp`
 * içinde kalır. Burada amaç yalnızca kullanıcıya geri gösterilecek ham desen
 * metnini çıkarmaktır (spec: "eşleşmeyen bir desen bile `patterns`'ta kalır").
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
    // Dosyanın olmaması beklenen durumdur. Başka her okuma hatası, kullanıcının
    // istediği kapsamın BİLİNMEDİĞİ anlamına gelir — o kapsamı varsaymak yerine
    // yüksek sesle başarısız olunur; sessizce farklı bir kapsam taramak, bu
    // özelliğin önlemek için var olduğu şeyin ta kendisidir.
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') {
      throw new Error(
        `\`${IGNORE_FILENAME}\` okunamadı: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
  }

  for (const pattern of exclude ?? []) {
    const trimmed = pattern.trim();
    if (trimmed === '') continue;
    rules = rules.concat(parseGitignore(`${trimmed}\n`));
    patterns.push(trimmed);
  }

  // Aynı desen her iki kaynaktan da gelmiş olabilir; kullanıcıya kapsama
  // beyanında tekrar tekrar göstermek yerine bir kez sayılır.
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
    // .gitignore yoksa varsayılan dışlamalar yeterlidir.
  }

  const { rules: excludeRules, patterns: excludedPatterns } =
    await readExcludeRules(root, opts.exclude);

  const files: ScannedFile[] = [];
  const skipped: SkippedFile[] = [];
  const allPaths: string[] = [];
  let excludedCount = 0;

  async function walk(dir: string, parentExcluded: boolean, parentGitignored: boolean): Promise<void> {
    const entries = await readdir(dir, { withFileTypes: true });
    for (const entry of entries) {
      const full = join(dir, entry.name);
      const rel = relative(root, full).split(sep).join('/');
      allPaths.push(rel);

      const isDir = entry.isDirectory();
      // Kullanıcının kendi tercihiyle dışladığı bir yol — üst dizini zaten
      // dışlanmışsa (parentExcluded) veya kendisi bir --exclude/.saglitzsecureignore
      // desenine uyuyorsa. `.gitignore`'dan tamamen ayrı tutulur: biri
      // kullanıcının bilinçli kararı, diğeri aracın sessiz varsayılanı.
      const excludedHere = parentExcluded || isIgnored(rel, isDir, excludeRules);
      // `.gitignore` ile dışlanan bir yol — üst dizini zaten dışlanmışsa
      // (parentGitignored) veya kendisi bir kurala uyuyorsa. Eskiden bu yollar
      // hiçbir yerde iz bırakmadan atlanıyordu; bir dosya `.gitignore`'a
      // eklendiğinde `verify_fixes` onu "silinmiş" sanıp bulguyu KAPANDI
      // sayıyordu — oysa dosya diskte duruyor, sadece artık okunmuyor. Bu
      // yüzden dizinlere de iniyoruz (ALWAYS_EXCLUDED'ın aksine): taranabilir
      // her dosyayı `skipped`'a adıyla yazabilmek için.
      const gitignoredHere = parentGitignored || isIgnored(rel, isDir, ignoreRules);

      if (entry.isSymbolicLink()) {
        if (!excludedHere && !gitignoredHere) {
          skipped.push({ path: rel, reason: 'Sembolik bağlantı — izlenmez.' });
        }
        continue;
      }

      if (ALWAYS_EXCLUDED.has(entry.name)) continue;

      if (isDir) {
        // .xcodeproj bir dizindir ama içeriği kaynak değildir; varlığı
        // proje tespiti için allPaths'e zaten yazıldı.
        if (entry.name.endsWith('.xcodeproj') || entry.name.endsWith('.xcworkspace')) continue;
        try {
          await walk(full, excludedHere, gitignoredHere);
        } catch (error) {
          // Tek bir okunamayan dizin (EACCES, ELOOP, ...) taramanın
          // tamamını düşürmemeli — "sessiz kayıp yok" burada da geçerlidir.
          // Dışlanmış bir dizin zaten kapsam dışıdır; okunamaması ayrıca
          // raporlanacak bir şey değildir.
          if (!excludedHere && !gitignoredHere) {
            skipped.push({
              path: rel,
              reason: `Dizin okunamadı: ${error instanceof Error ? error.message : String(error)}`,
            });
          }
        }
        continue;
      }

      if (!entry.isFile()) {
        if (!excludedHere && !gitignoredHere) {
          skipped.push({
            path: rel,
            reason: 'Normal dosya değil (soket, FIFO veya aygıt düğümü) — okunmadı.',
          });
        }
        continue;
      }

      if (!isScannedFile(entry.name)) continue;

      if (excludedHere) {
        // Taranmaya uygun bir dosya, ama kullanıcı onu bilinçli olarak
        // dışladı. `skipped`'a asla düşmez — bu ikisi farklı kategorilerdir.
        excludedCount += 1;
        continue;
      }

      if (gitignoredHere) {
        // Taranmaya uygun bir dosya, diskte duruyor, ama `.gitignore` onu
        // görünmez kılıyor. `excluded`'ın aksine burada dosya adı önemli:
        // `verifyFixes` bu listedeki yolları, "kapandı" sanılan ama aslında
        // sadece artık okunmayan bulgularla eşleştirmek için kullanır.
        skipped.push({
          path: rel,
          reason: '`.gitignore` ile dışlandı — dosya diskte duruyor ama bu taramada okunmadı.',
        });
        continue;
      }

      try {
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
      } catch (error) {
        // stat/readFile EACCES gibi bir sebeple başarısız olabilir; dosya
        // yine de skipped'a düşer, sessizce kaybolmaz.
        skipped.push({
          path: rel,
          reason: `Okunamadı: ${error instanceof Error ? error.message : String(error)}`,
        });
      }
    }
  }

  try {
    await walk(root, false, false);
  } catch (error) {
    throw new Error(
      `Keşif başarısız oldu: ${root} taranamadı — ${error instanceof Error ? error.message : String(error)}`,
    );
  }

  return {
    project: detectProject(root, allPaths),
    files,
    skipped,
    excluded: { count: excludedCount, patterns: excludedPatterns },
  };
}

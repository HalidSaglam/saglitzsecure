import { lineNumberAt } from './text.js';
import type { ScannedFile } from './types.js';

export const HEADER_NAMES = [
  'content-security-policy',
  'strict-transport-security',
  'x-content-type-options',
  'x-frame-options',
  'referrer-policy',
  'permissions-policy',
] as const;

export type HeaderName = (typeof HEADER_NAMES)[number];

export type HeaderSource =
  | 'next-config' | 'vercel-json' | 'middleware' | 'headers-file' | 'netlify-toml' | 'helmet' | 'source';

export interface HeaderHit {
  name: HeaderName;
  /** Okunamayan değerler için tanımsız — helmet gibi kaynaklar header'ı beyan eder ama değerini vermez. */
  value?: string;
  file: string;
  line: number;
  source: HeaderSource;
}

export function parseCsp(value: string): Map<string, string[]> {
  const out = new Map<string, string[]>();
  for (const part of value.split(';')) {
    const tokens = part.trim().split(/\s+/).filter((t) => t !== '');
    const name = tokens.shift();
    if (name === undefined) continue;
    const key = name.toLowerCase();
    // CSP'de bir yönerge tekrarlanırsa tarayıcı İLKİNİ uygular, sonrakileri
    // yok sayar. Son yazanı kazanan yapmak, gerçekte uygulanan politikanın
    // tersini değerlendirmek demektir.
    if (!out.has(key)) out.set(key, tokens);
  }
  return out;
}

/** CSP'de bir yönerge yoksa `default-src` devreye girer; kural bunu bilmek zorundadır. */
export function effectiveDirective(
  csp: ReadonlyMap<string, string[]>,
  name: string,
): string[] | undefined {
  return csp.get(name) ?? csp.get('default-src');
}

function sourceOf(path: string): HeaderSource {
  const base = path.split('/').pop() ?? '';
  if (base.startsWith('next.config.')) return 'next-config';
  if (base === 'vercel.json') return 'vercel-json';
  if (base === '_headers') return 'headers-file';
  if (base === 'netlify.toml') return 'netlify-toml';
  if (/^(middleware|proxy)\.(ts|js|mjs)$/.test(base)) return 'middleware';
  return 'source';
}

/**
 * Bir header adının değerini, adın hemen ardındaki metinden okur. Tırnaklı
 * dört biçim `after` penceresine karşı denenir; tırnaksız `_headers` biçimi
 * ayrıca satırın tamamına (`restOfLine`) karşı denenir çünkü sabit 600
 * karakterlik pencere uzun, çok kaynaklı CSP değerlerini sessizce keser.
 * Hepsi metin düzeyindedir — hiçbir yapılandırma dosyası çalıştırılmaz
 * (spec §6.1).
 */
const QUOTED_VALUE_PATTERNS: readonly RegExp[] = [
  /^["']?\s*,\s*["']?value["']?\s*:\s*(["'`])([\s\S]*?)\1/,   // { key: 'X', value: 'v' }
  /^["']?\s*,\s*(["'`])([\s\S]*?)\1\s*\)/,                     // .set('X', 'v')
  /^["']?\s*:\s*(["'`])([\s\S]*?)\1/,                          // 'X': 'v'
  /^["']?\s*=\s*(["'`])([\s\S]*?)\1/,                          // X = "v"   (toml)
];

const BARE_VALUE_PATTERN = /^\s*:[ \t]*([^\r\n]+)/;          // X: v      (_headers)

const NAME_BOUNDARY = /[A-Za-z0-9-]/;

/**
 * Bir header adı, yalnızca bildirimin geçebileceği yerde sayılmalıdır — değerin
 * geçtiği yerde değil. Aksi hâlde bir CSP değerinin içindeki
 * `report-uri /x-frame-options` metni, X-Frame-Options'ı "tanımlı ama
 * okunamıyor" diye kaydettirir; Task 8 bunu meşru helmet durumuyla
 * karıştırıp gerçekten eksik olan korumayı sessizce geçer.
 *
 * Ad, önünde bir bildirim sınırı (satır başı, `(`, `,`, `{`, `[`, `:`, `;`)
 * ve ardında bir değer başlatıcı (`,`, `:`, `=`, `)`) olduğunda sayılır;
 * her iki tarafta tek bir tırnak atlanabilir.
 */
const DECLARATION_BEFORE = /(?:^|[(,{\[:;\n])\s*["'`]?\s*$/;
const VALUE_INTRODUCER_AFTER = /^["'`]?\s*[,:=)]/;

function readValue(after: string, restOfLine: string): string | undefined {
  for (const pattern of QUOTED_VALUE_PATTERNS) {
    const match = pattern.exec(after);
    if (match === null) continue;
    const captured = match[2] ?? match[1];
    if (captured === undefined) continue;
    const value = captured.trim();
    // Çözülmemiş şablon değişkeni taşıyan bir değer, tarayıcının göreceği değer
    // değildir. `undefined` dönmek — "tanımlı ama okunamıyor" — burada dürüst
    // olan tek cevaptır; uydurulmuş bir dize rapora gerçek politikaymış gibi girer.
    if (value.includes('${')) return undefined;
    if (value !== '') return value;
  }
  const bareMatch = BARE_VALUE_PATTERN.exec(restOfLine);
  if (bareMatch !== null) {
    const captured = bareMatch[1];
    if (captured !== undefined) {
      const value = captured.trim();
      if (value.includes('${')) return undefined;
      if (value !== '') return value;
    }
  }
  return undefined;
}

const HELMET_CALL = /\bhelmet\s*\(/;

/** Gerçek bir projede `helmet` her zaman bir yerden gelir; gelmiyorsa bu çağrı o kütüphane değildir. */
const HELMET_IMPORT = /(?:from\s+['"]helmet['"]|require\(\s*['"]helmet['"]\s*\))/;

/**
 * Aynı dosyada `helmet` adında yerel bir tanım varsa çağrı onu gölgeler.
 * `const helmet = require('helmet')` bu kuralın istisnasıdır: sağ taraf npm
 * paketini içe aktarıyor, yerel bir adlandırma değil — negatif ileriye bakış
 * bunu eler.
 */
const HELMET_LOCAL_DECLARATION =
  /\b(?:function\s+helmet\s*\(|(?:const|let|var)\s+helmet\s*=(?!\s*require\(\s*['"]helmet['"]\s*\)))/;

/** helmet'in varsayılan olarak yerleştirdiği header'lar. Değerleri okunamaz. */
const HELMET_DEFAULTS: readonly HeaderName[] = [
  'content-security-policy',
  'strict-transport-security',
  'x-content-type-options',
  'x-frame-options',
  'referrer-policy',
];

export function extractHeaders(files: readonly ScannedFile[]): Map<HeaderName, HeaderHit> {
  const hits = new Map<HeaderName, HeaderHit>();

  function record(hit: HeaderHit): void {
    const existing = hits.get(hit.name);
    // Değeri olan tespit, değeri olmayana her zaman tercih edilir. İki değerli
    // tespit arasında SONUNCUSU kazanır: `setHeader` semantiği budur ve
    // yapılandırma dizilerinde de sonraki giriş öncekini ezer.
    if (existing === undefined || hit.value !== undefined) hits.set(hit.name, hit);
  }

  for (const file of files) {
    // Markdown ve benzeri düzyazı dosyaları yapılandırma değildir; içlerinde
    // geçen header adı bir beyan değil, bir cümledir.
    if (/\.(md|mdx|txt)$/i.test(file.path)) continue;

    const lower = file.source.toLowerCase();
    const source = sourceOf(file.path);

    for (const name of HEADER_NAMES) {
      let from = 0;
      for (;;) {
        const index = lower.indexOf(name, from);
        if (index < 0) break;
        from = index + name.length;

        const beforeChar = file.source[index - 1];
        const afterChar = file.source[index + name.length];
        if (beforeChar !== undefined && NAME_BOUNDARY.test(beforeChar)) continue;
        // `Content-Security-Policy-Report-Only` uygulayıcı header değildir.
        if (afterChar !== undefined && NAME_BOUNDARY.test(afterChar)) continue;

        const before = file.source.slice(Math.max(0, index - 40), index);
        const afterName = file.source.slice(index + name.length, index + name.length + 8);
        if (!DECLARATION_BEFORE.test(before)) continue;
        if (!VALUE_INTRODUCER_AFTER.test(afterName)) continue;

        const lineEnd = file.source.indexOf('\n', index);
        const restOfLine = file.source.slice(
          index + name.length,
          lineEnd < 0 ? file.source.length : lineEnd,
        );
        const value = readValue(
          file.source.slice(index + name.length, index + name.length + 600),
          restOfLine,
        );
        const hit: HeaderHit = {
          name,
          file: file.path,
          line: lineNumberAt(file.source, index),
          source,
        };
        if (value !== undefined) hit.value = value;
        record(hit);
      }
    }

    if (
      HELMET_CALL.test(file.source) &&
      HELMET_IMPORT.test(file.source) &&
      !HELMET_LOCAL_DECLARATION.test(file.source)
    ) {
      const index = file.source.search(HELMET_CALL);
      for (const name of HELMET_DEFAULTS) {
        record({ name, file: file.path, line: lineNumberAt(file.source, index), source: 'helmet' });
      }
    }
  }

  return hits;
}

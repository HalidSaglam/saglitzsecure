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
    out.set(name.toLowerCase(), tokens);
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
 * Bir header adının değerini, adın hemen ardındaki metinden okur. Dört biçim
 * kapsanır ve hepsi metin düzeyindedir — hiçbir yapılandırma dosyası
 * çalıştırılmaz (spec §6.1).
 */
const VALUE_PATTERNS: readonly RegExp[] = [
  /^["']?\s*,\s*["']?value["']?\s*:\s*(["'`])([\s\S]*?)\1/,   // { key: 'X', value: 'v' }
  /^["']?\s*,\s*(["'`])([\s\S]*?)\1\s*\)/,                     // .set('X', 'v')
  /^["']?\s*:\s*(["'`])([\s\S]*?)\1/,                          // 'X': 'v'
  /^["']?\s*=\s*(["'`])([\s\S]*?)\1/,                          // X = "v"   (toml)
  /^\s*:[ \t]*([^\r\n]+)/,                                      // X: v      (_headers)
];

const NAME_BOUNDARY = /[A-Za-z0-9-]/;

function readValue(after: string): string | undefined {
  for (const pattern of VALUE_PATTERNS) {
    const match = pattern.exec(after);
    if (match === null) continue;
    const captured = match[2] ?? match[1];
    if (captured === undefined) continue;
    const value = captured.trim();
    if (value !== '') return value;
  }
  return undefined;
}

const HELMET_CALL = /\bhelmet\s*\(/;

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
    // Değeri olan bir tespit, değeri olmayana tercih edilir: bir kuralın
    // CSP'yi denetleyebilmesi için değerini okuyabilmesi gerekir.
    if (existing === undefined || (existing.value === undefined && hit.value !== undefined)) {
      hits.set(hit.name, hit);
    }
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

        const before = file.source[index - 1];
        const after = file.source[index + name.length];
        if (before !== undefined && NAME_BOUNDARY.test(before)) continue;
        // `Content-Security-Policy-Report-Only` uygulayıcı header değildir.
        if (after !== undefined && NAME_BOUNDARY.test(after)) continue;

        const value = readValue(file.source.slice(index + name.length, index + name.length + 600));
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

    if (HELMET_CALL.test(file.source)) {
      const index = file.source.search(HELMET_CALL);
      for (const name of HELMET_DEFAULTS) {
        record({ name, file: file.path, line: lineNumberAt(file.source, index), source: 'helmet' });
      }
    }
  }

  return hits;
}

import { maskSecrets } from './mask.js';
import type { Evidence } from './types.js';

const MAX_EXCERPT = 200;

export function lineNumberAt(source: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < source.length; i += 1) {
    if (source.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

export function lineTextAt(source: string, line: number): string {
  return source.split('\n')[line - 1] ?? '';
}

/**
 * Kanıt üretmenin tek yolu. Maskeleme ve uzunluk kırpma burada yapılır,
 * her kuralda ayrı ayrı değil — bir kuralın maskelemeyi unutması, sırrın
 * rapora düşmesi demektir (spec §5.2).
 */
export function evidenceAt(
  file: string,
  source: string,
  index: number,
  note?: string,
): Evidence {
  const line = lineNumberAt(source, index);
  const raw = lineTextAt(source, line);
  const masked = maskSecrets(raw).trim();
  const excerpt = masked.length > MAX_EXCERPT ? `${masked.slice(0, MAX_EXCERPT)}…` : masked;

  const evidence: Evidence = { file, line, excerpt };
  if (note !== undefined) evidence.note = note;
  return evidence;
}

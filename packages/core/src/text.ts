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
  redact?: string,
): Evidence {
  const line = lineNumberAt(source, index);
  const raw = lineTextAt(source, line);

  // `maskSecrets` yalnızca tanınan sağlayıcı biçimlerini maskeler. Ad-tabanlı
  // tespitin yakaladığı değerler tanım gereği o biçimlere uymaz — kural, sırrın
  // tam metnini bildiği için burada veriyor. Verilmezse rapor sırrın ikinci
  // kopyası olur (spec §5.2).
  //
  // Sağlayıcı biçimindeki anahtarlarda `redact` KULLANILMAZ: orada `maskSecrets`
  // okunabilir bir önek bırakır ve kullanıcı hangi anahtardan söz edildiğini
  // anlar. Biçimsiz bir değerde ise gösterilecek bir kimlik yoktur; tamamı gider.
  const redacted =
    redact !== undefined && redact.length > 0 ? raw.split(redact).join('***') : raw;

  const masked = maskSecrets(redacted).trim();
  const excerpt = masked.length > MAX_EXCERPT ? `${masked.slice(0, MAX_EXCERPT)}…` : masked;

  const evidence: Evidence = { file, line, excerpt };
  if (note !== undefined) evidence.note = note;
  return evidence;
}

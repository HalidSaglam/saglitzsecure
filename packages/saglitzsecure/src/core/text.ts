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
 * The only way to produce evidence. Masking and length trimming happen here, not
 * separately in every rule — one rule forgetting to mask means a secret lands in
 * the report (spec §5.2).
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

  // `maskSecrets` only masks recognised provider formats. Values caught by
  // name-based detection do not, by definition, match those formats — the rule
  // passes the secret's exact text here because it knows it. Without it the
  // report becomes a second copy of the secret (spec §5.2).
  //
  // `redact` is NOT used for provider-format keys: there `maskSecrets` leaves a
  // readable prefix and the user can tell which key is meant. A value with no
  // format has no identity worth showing, so all of it goes.
  const redacted =
    redact !== undefined && redact.length > 0 ? raw.split(redact).join('***') : raw;

  const masked = maskSecrets(redacted).trim();
  const excerpt = masked.length > MAX_EXCERPT ? `${masked.slice(0, MAX_EXCERPT)}…` : masked;

  const evidence: Evidence = { file, line, excerpt };
  if (note !== undefined) evidence.note = note;
  return evidence;
}

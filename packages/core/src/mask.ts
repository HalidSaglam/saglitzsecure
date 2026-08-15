/**
 * Bilinen sır biçimlerini maskeler. Bir güvenlik aracının raporu, sırların
 * ikinci kopyası olmamalıdır (spec §5.2).
 *
 * Okunabilir bir önek bırakılır: kullanıcı hangi anahtarın kastedildiğini
 * anlamalı, ama değeri raporu okuyan herkes öğrenmemeli.
 */
const KEEP = 10;

const TOKEN_PATTERNS: readonly RegExp[] = [
  /\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{8,}/g,
  /\bghp_[A-Za-z0-9]{20,}/g,
  /\bgho_[A-Za-z0-9]{20,}/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,}/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\bAIza[0-9A-Za-z\-_]{20,}/g,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}/g,
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g,
];

const PEM_BLOCK = /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g;

export function maskSecrets(text: string): string {
  let out = text.replace(PEM_BLOCK, '-----BEGIN PRIVATE KEY-----***-----END PRIVATE KEY-----');
  for (const pattern of TOKEN_PATTERNS) {
    out = out.replace(pattern, (match) =>
      match.length <= KEEP ? '***' : `${match.slice(0, KEEP)}***`,
    );
  }
  return out;
}

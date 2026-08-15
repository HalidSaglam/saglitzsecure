import type { Evidence, ScannedFile } from './types.js';
import { evidenceAt } from './text.js';

/**
 * "Eksik yapılandırma" bulgularının kanıt sorunu: eksik olan şeyin bir satırı
 * yoktur. Çözüm, o yapılandırmanın *bulunması gereken* dosyayı göstermektir —
 * kullanıcı böylece nereye bakacağını bilir.
 */
const ANCHOR_PREFERENCE = [
  'next.config.ts', 'next.config.mjs', 'next.config.js', 'next.config.cjs',
  'vercel.json', 'middleware.ts', 'proxy.ts', 'middleware.js', '_headers',
  'netlify.toml', 'package.json',
];

export function configAnchor(files: readonly ScannedFile[], note: string): Evidence {
  for (const name of ANCHOR_PREFERENCE) {
    const file = files.find((f) => f.path === name || f.path.endsWith(`/${name}`));
    if (file !== undefined) return evidenceAt(file.path, file.source, 0, note);
  }
  return {
    file: '.',
    line: 1,
    excerpt: '',
    note: `${note} (Yapılandırma içerebilecek bir dosya bulunamadı.)`,
  };
}

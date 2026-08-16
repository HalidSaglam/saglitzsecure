import type { Evidence, ScannedFile } from './types.js';
import { evidenceAt } from './text.js';

/**
 * The evidence problem with "missing configuration" findings: the thing that is
 * missing has no line. The fix is to point at the file where that configuration
 * *should* live — so the user knows where to look.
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
    note: `${note} (No file that could hold this configuration was found.)`,
  };
}

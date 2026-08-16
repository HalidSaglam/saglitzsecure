import type { ProjectProfile, ScannedFile } from './core/index.js';

/**
 * The project's own idiom: the facts read from THIS project that a remediation step
 * can legitimately be fitted to. Three uses, and they are separate claims:
 *
 *   1. `change.tailored` (`isTailored`, `remediation.ts`) — "a fact relevant to this
 *      rule was read"; still NOT "the snippet fits";
 *   2. `change.idiom` (`idiomFor`) — the evidence: which facts were read;
 *   3. selecting `change.snippet` (`snippet.ts`) — a knowledge document may DECLARE,
 *      with an `<!-- idiom: fact=value -->` marker, which of its `## Correct
 *      configuration` blocks is written for which value of which field below. When
 *      exactly one marked block names a value this project actually has, that block
 *      becomes the snippet and `change.snippetSelectedFor` records why. When nothing
 *      matches, nothing is guessed: the whole section is returned, as before.
 *
 * The markers name FIELDS OF THIS INTERFACE and values this module can actually
 * produce — never a free-text label. `COOKIE_APIS`, `HEADER_CONFIG_FILES` and
 * `ENV_EXAMPLE_FILES` below are those domains (the other two come from the discovery
 * layer), and `snippet.ts`'s validator holds every marker in the corpus to them.
 *
 * This module only DETECTS. `remediation.ts` makes the decision.
 */
export interface ProjectIdiom {
  framework: string[];
  packageManager?: ProjectProfile['packageManager'];
  cookieApi?: string;
  headerConfigFile?: string;
  envExampleFile?: string;
}

/** Every value `detectIdiom` can put into `cookieApi`. */
export const COOKIE_APIS = [
  'res.cookie',
  'reply.cookie',
  'cookies().set',
  'cookieStore.set',
  'res.cookies.set',
  'response.cookies.set',
] as const;

/**
 * The framework-specific file beats the generic one: that is where the user manages this.
 * Also the complete set of values `headerConfigFile` can carry.
 */
export const HEADER_CONFIG_FILES = [
  'next.config.ts', 'next.config.mjs', 'next.config.js', 'next.config.cjs',
  'middleware.ts', 'proxy.ts', 'middleware.js',
  'vercel.json', 'netlify.toml', '_headers',
];

/**
 * `envExampleFile` carries a PATH, so its values are not enumerable; its BASENAMES
 * are, and this is that list. The matching regex is built from it so the two cannot
 * disagree.
 */
export const ENV_EXAMPLE_FILES = ['.env.example', '.env.sample', '.env.template'];

const EXAMPLE_ENV = new RegExp(
  `^(${ENV_EXAMPLE_FILES.map((n) => n.replace(/\./g, '\\.')).join('|')})$`,
);

function basename(path: string): string {
  return path.split('/').pop() ?? '';
}

export function detectIdiom(
  files: readonly ScannedFile[],
  project: ProjectProfile,
): ProjectIdiom {
  // Sorted longest to shortest: `res.cookie` is a substring of
  // `res.cookies.set` (`res.cookie` + `s.set`). Counting the short pattern first
  // would produce a counter that never sees the more specific long one.
  const byLengthDesc = [...COOKIE_APIS].sort((a, b) => b.length - a.length);

  const counts = new Map<string, number>();
  for (const file of files) {
    // The range a long pattern occupies does not count a short pattern inside
    // it a second time — otherwise a single `res.cookies.set` call would be
    // counted both as itself and as the `res.cookie` within it.
    const claimed: Array<[number, number]> = [];
    for (const api of byLengthDesc) {
      // Dots and parentheses are regex metacharacters; rather than escaping them, this counts plain text.
      let index = 0;
      let n = 0;
      for (;;) {
        const at = file.source.indexOf(api, index);
        if (at < 0) break;
        const end = at + api.length;
        index = end;
        if (claimed.some(([s, e]) => at < e && end > s)) continue;
        claimed.push([at, end]);
        n += 1;
      }
      if (n > 0) counts.set(api, (counts.get(api) ?? 0) + n);
    }
  }

  // A project may mix several forms; the dominant one is its idiom.
  const cookieApi = [...counts.entries()].sort((a, b) => b[1] - a[1])[0]?.[0];

  const headerConfigFile = HEADER_CONFIG_FILES.find((name) =>
    files.some((file) => basename(file.path) === name),
  );

  const envExampleFile = files.find((file) => EXAMPLE_ENV.test(basename(file.path)))?.path;

  const idiom: ProjectIdiom = { framework: project.framework };
  if (project.packageManager !== undefined) idiom.packageManager = project.packageManager;
  if (cookieApi !== undefined) idiom.cookieApi = cookieApi;
  if (headerConfigFile !== undefined) idiom.headerConfigFile = headerConfigFile;
  if (envExampleFile !== undefined) idiom.envExampleFile = envExampleFile;
  return idiom;
}

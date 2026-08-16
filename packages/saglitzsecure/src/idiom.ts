import type { ProjectProfile, ScannedFile } from '@saglitz/security-core';

/**
 * The project's own idiom. `remediation_plan` does NOT use this to fit the CODE
 * it produces to the project — no such adaptation exists today. Where it is
 * used: to decide `change.tailored` (`isTailored`) and to list the facts that
 * were read in `change.idiom` (`idiomFor`, `remediation.ts`). It is true that
 * handing a `cookies().set` example to a project that uses `res.cookie` is a
 * technically correct but inapplicable plan — but the thing that would prevent
 * that does NOT exist yet in this release; `change.snippet` is the same in every
 * project today (see the doc comment on `RemediationStep.change.snippet`, spec
 * §5.1). This type PROMISES no lasting capability here; it only carries what was
 * detected.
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

const COOKIE_APIS = [
  'res.cookie',
  'reply.cookie',
  'cookies().set',
  'cookieStore.set',
  'res.cookies.set',
  'response.cookies.set',
] as const;

/** The framework-specific file beats the generic one: that is where the user manages this. */
const HEADER_CONFIG_PREFERENCE = [
  'next.config.ts', 'next.config.mjs', 'next.config.js', 'next.config.cjs',
  'middleware.ts', 'proxy.ts', 'middleware.js',
  'vercel.json', 'netlify.toml', '_headers',
];

const EXAMPLE_ENV = /^\.env\.(example|sample|template)$/;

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

  const headerConfigFile = HEADER_CONFIG_PREFERENCE.find((name) =>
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

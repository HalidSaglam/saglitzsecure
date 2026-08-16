import { realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

/**
 * Whether this module is the program node was asked to RUN, as opposed to a module
 * something else imported.
 *
 * The obvious form of this check — ``import.meta.url === `file://${process.argv[1]}` `` —
 * is wrong in exactly the case that matters, and wrong SILENTLY. `import.meta.url` is
 * always the module's REAL path (the ESM loader resolves symlinks); `process.argv[1]` is
 * the path node was GIVEN, unresolved. npm installs a bin as a SYMLINK
 * (`node_modules/.bin/saglitzsecure` → `../saglitzsecure/dist/cli.js`), and that symlink
 * is exactly how `npx saglitzsecure` and
 * `npx -y --package=saglitzsecure saglitzsecure-mcp` invoke us. So for EVERY real user
 * the two strings differed and the guard was false: the CLI printed nothing and exited
 * 0, and the MCP server exited before speaking a word — both of which look like success
 * from the outside. Running the file directly (`node dist/cli.js`), which is how it was
 * tested, was the one case where the two strings agreed.
 *
 * Both sides are therefore resolved to a real path before being compared.
 * `realpathSync` can throw (a path deleted between spawn and this call, or a `metaUrl`
 * that is not a `file:` URL); a throw means we cannot PROVE we are the entrypoint, and
 * not running is the safe answer — an imported module that runs `main()` anyway is worse
 * than a bin that does not start, because the second is at least visible.
 */
export function isDirectEntrypoint(metaUrl: string, argv1: string | undefined): boolean {
  if (argv1 === undefined) return false;
  try {
    return realpathSync(argv1) === realpathSync(fileURLToPath(metaUrl));
  } catch {
    return false;
  }
}

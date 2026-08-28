/**
 * Shared assertions for the test suite. Kept out of any `*.test.ts` file so that
 * importing it does not drag another suite's `describe` blocks into the run —
 * the same reason `advisory-sections.ts` lives on its own.
 */

/**
 * The first element of a list that the test claims is non-empty.
 *
 * `noUncheckedIndexedAccess` types `list[0]` and `const [x] = list` as
 * `T | undefined`, and it is right to: an empty list is precisely what a broken
 * production path returns. Reaching through it with `!` would turn that into a
 * `TypeError` on whichever property the next line happens to read — a failure
 * that names the property rather than the thing that was actually missing.
 * This names it.
 */
export function first<T>(list: readonly T[], what: string): T {
  const [item] = list;
  if (item === undefined) {
    throw new Error(
      list.length === 0
        ? `expected at least one ${what}, got an empty list`
        : `expected a ${what} at index 0, got undefined`,
    );
  }
  return item;
}

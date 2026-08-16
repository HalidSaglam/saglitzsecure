/**
 * Sections tied to no rule that exist deliberately all the same:
 * `deep_review_protocol` rests on them for the areas the engine cannot reach
 * (authorization, tenant isolation, business logic abuse). The list is explicit
 * so that an orphan section added by accident is still caught.
 *
 * It lives in its own file because two tests need it, and `import`ing one test
 * from another pulls in that file's `describe` blocks too — the suites would run
 * a second time and the counts would inflate silently. vitest does not collect
 * this file because it does not match the `*.test.ts` pattern.
 */
export const ADVISORY_SECTIONS: ReadonlySet<string> = new Set([
  'doctrine/authorization',
  'doctrine/tenant-isolation',
  'doctrine/business-logic-abuse',
]);

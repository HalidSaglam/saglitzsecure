//
// Recognising a `next/headers` cookie store that has been BOUND to a name.
//
// Since Next.js 15 (`v15.0.0-RC`, "`cookies` is now an async function") `cookies()` from
// `next/headers` returns a Promise, so the chained `cookies().set(...)` this repository
// used to be the only next/headers spelling it knew does not work at all on a current
// Next.js: `Promise.set` is not a function. Next's own reference page writes every
// example as two steps —
//
//     const cookieStore = await cookies()
//     cookieStore.set('name', 'lee', { secure: true })
//
// — and so does this repository's own `doctrine/session-and-cookies`. The tool could not
// see the very form it tells people to write.
//
// `.set(` is one of the most common method calls in JavaScript: `Map`, `Set`,
// `URLSearchParams`, `Headers`, `FormData`, a cache, a store, a React state setter. So
// `.set(` ALONE earns nothing here. Two things have to hold in the SAME FILE:
//
//   1. the file imports `next/headers` (`from`, a bare `import`, or `require`), and
//   2. the identifier is one this file assigns `cookies()` to, with or without `await`.
//
// Both are TEXT MATCHES over the source. Nothing here parses. The single exception is that
// a line whose first characters — after any spaces or tabs, and nothing else — are `//` is
// blanked first, which is what catches the leftover `// const store = await cookies();`
// above an unrelated `Map`. A form feed, a no-break space, U+2028, or a CR-only file (which
// is one line to a `\n` split) therefore leaves the comment unblanked. All four fail towards
// reporting rather than towards silence, which is the direction this file cares about.
//
// THAT EXCEPTION IS DELIBERATELY THE WHOLE OF IT, and the reason is worth recording rather
// than rediscovering. This file briefly carried a real lexer — string, template,
// interpolation and regular-expression states, with recursion and a fail-safe — so that an
// embedded copy of the recommended block could not be mistaken for code. It was rewritten
// four times and each rewrite closed one silent-loss class and opened another: a fixed
// blank-to-end-of-file on an unpaired quote (one apostrophe in one JSX sentence blinded the
// whole file), then a stack overflow on a VALID nested template literal that threw out of
// `cookieStoreBindings`, took the whole cookie rule down with it, and cost every cookie
// finding in every file of the scan — including the Express `res.cookie` path, which has
// nothing to do with `next/headers`.
//
// The disease being treated is a DISCLOSED false positive that needs someone to store this
// tool's own snippet in a string. The cure had become capable of silently reporting nothing
// at all, repository-wide, from one ordinary source file. For a scanner whose whole claim is
// that it does not overclaim and does not go quiet, that trade is the wrong way round. So the
// lexer is gone and the rule below is line-oriented: it cannot desync, cannot recurse, cannot
// look past the line it is on, and has no state that crosses a newline.
//
// WHAT THE PRODUCT THEREFORE CANNOT SEE — all of it disclosed in the cookie rule's
// `limitations`, in a user's terms:
//
//   - a `next/headers` import and a `const store = await cookies()` written inside a string,
//     a template literal, a block comment, or a `//` comment that FOLLOWS code on the same
//     line, are all read as though they were code. A file that stores the recommended block
//     as data is a false-positive candidate for the rule that produced it.
//   - block scope and reassignment: the binding is matched by name across the whole file.
//   - which SYMBOL came from the module: `import { headers } from 'next/headers'` beside a
//     `cookies` imported from your own library passes the import test.
//   - a `.set(` written inside a literal, when the identifier is genuinely bound elsewhere.
//
// Those four make the tool say something about code that is not cookie code. They cannot
// make it go quiet. But the IMPORT TEST can, and that is a separate class which has to be
// stated separately rather than folded into a reassuring sentence: the specifier has to
// follow the keyword with nothing but whitespace and BLOCK comments in between.
// Thirteen of fifteen spellings tested are seen. The two that are not:
//
//   - a LINE comment between the keyword and the specifier, with the specifier on the next
//     line. Tolerating it needs a variable-length alternative in `IMPORT_GAP`, which is what
//     made that construct exponential; the spelling is exotic and the construct is not safe.
//   - an indirection through a variable — `const req = createRequire(import.meta.url);` then
//     `req('next/headers')` — where the keyword is not adjacent to the specifier at all, and
//     recognising it means tracking what `req` was bound to.
//
// Both are disclosed in the rule's `limitations`, not guessed at.
//

/**
 * A block comment, in the unrolled form (`/*`, then alternating runs that can each only be
 * entered one way). The naive spellings — `/\*.*?\*\/`, or `(?:[^*]|\*(?!\/))*` — both give
 * the engine two ways to consume a `*`, which is quadratic on a comment full of them. This
 * one is deterministic at every position: 200 000 `*` characters measure 0.94 ms.
 */
const BLOCK_COMMENT = String.raw`/\*[^*]*\*+(?:[^/*][^*]*\*+)*/`;

/**
 * What may legally separate the pieces of an import statement: whitespace and block comments,
 * any number of them in any order. TWO alternatives, and the count is the point.
 *
 * The property this needs is NOT "at most one alternative can start at a given position" —
 * that weaker claim is what an earlier version of this comment argued, and it is not enough.
 * It is "a given span can be consumed in exactly ONE way". These two have it: `\s` is fixed
 * length 1, and `BLOCK_COMMENT` must terminate at the block-comment close sequence, so
 * neither has a choice about where it ends.
 *
 * A line-comment alternative (`//[^\n]*`) was here for one commit and did not have it. Its
 * end is variable — `[^\n]*` is greedy but backtrackable — and every trailing whitespace
 * character it gives back is immediately re-consumable by `\s` on the next iteration of the
 * outer `*`. A line comment with k trailing spaces therefore admits k+1 partitions of the
 * same span, and m such lines multiply: measured growth was ~3x PER LINE. That is
 * EXPONENTIAL, not quadratic — worse than the quadratic bug it sat next to, which needed
 * 200 000 characters to reach 70 s where this reached 19 s at 530 bytes, on input as
 * ordinary as a block comment, then a line comment, then two trailing spaces — the shape
 * written out in full in the timing fixtures, where it can be quoted without closing this
 * comment — repeated sixteen times.
 *
 * Block-comment-led lines are not blanked (they do not begin with
 * `//`) and trailing whitespace on comment lines is everywhere, so nothing exotic is needed;
 * an NBSP, form-feed or U+2028 indent does it in 248 bytes, because `WHOLE_LINE_COMMENT`
 * does not treat those as indentation while `\s` crosses them happily. `runRules` has no
 * timeout, so it presents as a scan that never returns.
 *
 * The spelling it bought back — `import { cookies } from // the module` then the specifier on
 * the next line — is exotic. The construct that bought it is not safe. Dropping it costs one
 * row of the matrix and removes a whole failure class, which is the trade this sequence has
 * now made twice and been right about twice.
 */
const IMPORT_GAP = `(?:\\s|${BLOCK_COMMENT})*`;

/**
 * The module specifier in the position that makes it an IMPORT rather than a mention:
 * `from 'next/headers'`, a bare `import 'next/headers'`, `require('next/headers')`,
 * `import('next/headers')` — with BLOCK comments tolerated between the pieces, which is what
 * makes the ordinary Next.js/webpack spelling visible: a dynamic `import(...)` whose argument
 * is preceded by a `webpackChunkName` magic comment. (That spelling is written out in full in
 * the test fixtures, where it can be quoted without closing this comment.) A LINE comment
 * between the keyword and the specifier is not tolerated — see `IMPORT_GAP` for why that
 * alternative was removed.
 *
 * Requiring the keyword and not merely the quotes keeps prose and path fragments out. It
 * does NOT distinguish an import from a copy of one written inside a string — that needs to
 * know where literals begin and end, which is exactly the machinery this file no longer has.
 * Tolerating a comment does not loosen that: `IMPORT_GAP` matches only whitespace and
 * comments, so nothing else can be skipped over to reach the specifier, and a quoted
 * `'next/headers'` with no keyword in front of it stays invisible.
 *
 * The parenthesis group is `(?:\(GAP)?` and NOT `\(?GAP`, and the difference is not style.
 * With an optional `\(` sitting between two gaps, a run of whitespace can be split between
 * them in O(n) ways, so a non-matching run cost O(n²): 4 000 characters took 26.8 ms, 16 000
 * took 428 ms, 64 000 took 6.7 s. `blankLineComments` MANUFACTURES exactly that input — a
 * block of `//` lines becomes one contiguous whitespace run — so the same 63 KB file cost
 * 0.0 ms unblanked and 6.8 s blanked. `runRules` has no timeout, so that was a hang with no
 * diagnostic at all, worse than the `RangeError` this file's history is otherwise about: at
 * least that one reported itself. The form below is linear on every adversarial input tried:
 * 200 000 characters of whitespace, of one comment, of `*` characters, of `/*` pairs, of
 * 20 000 separate comments, and of an unterminated comment, all under 1.4 ms.
 */
const NEXT_HEADERS_IMPORT = new RegExp(
  `(?:\\bfrom|\\bimport|\\brequire)${IMPORT_GAP}(?:\\(${IMPORT_GAP})?['"]next/headers['"]`,
);

/** A line whose first characters, after any spaces or tabs, are `//`. Nothing else counts. */
const WHOLE_LINE_COMMENT = /^[ \t]*\/\//;

/**
 * `source` with every whole-line `//` comment replaced by spaces of the same length.
 *
 * Length-preserving and line-local: no character outside the line ever changes, so the worst
 * this can get wrong is bounded to one line, and every index into the result is an index into
 * the original.
 *
 * It deliberately does NOT blank a `//` that follows code on the same line. Deciding whether
 * such a `//` opens a comment or sits inside a string (`'https://example.com'`,
 * `` `${base}//${path}` ``) requires knowing where literals begin and end — the entire
 * problem this function exists to avoid having. A trailing comment is therefore read as
 * code, which can only ever produce a finding, never suppress one.
 */
export function blankLineComments(source: string): string {
  return source
    .split('\n')
    .map((line) => (WHOLE_LINE_COMMENT.test(line) ? ' '.repeat(line.length) : line))
    .join('\n');
}

/**
 * `const store = await cookies()`, and the same with `let`/`var`, without `await`, with a
 * type annotation, and with an `export` in front (the `\b` before the keyword allows it).
 *
 * The annotation is `[^=;\n]+` rather than anything cleverer: it must stop before the `=`
 * it is looking for, and a type containing `=` (a default type parameter) is rarer than
 * the cost of getting the balancing wrong.
 */
const COOKIES_BINDING =
  /\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=;\n]+)?=\s*(?:await\s+)?cookies\s*\(\s*\)/g;

/**
 * Every identifier this file binds `cookies()` to, deduplicated, in binding order.
 * Empty for a file that does not IMPORT `next/headers` in live code — see the header note:
 * without the import, `cookies` could be any local helper.
 */
export function cookieStoreBindings(source: string): string[] {
  // Whole-line comments are removed first; nothing else is. See the header note for what
  // that leaves visible and why the alternative was worse.
  const code = blankLineComments(source);
  if (!NEXT_HEADERS_IMPORT.test(code)) return [];
  const names = new Set<string>();
  COOKIES_BINDING.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = COOKIES_BINDING.exec(code)) !== null) names.add(match[1]!);
  return [...names];
}

/**
 * A global pattern matching `<binding>.set(` for every identifier this file binds
 * `cookies()` to, or `undefined` when it binds none — which is the signal to both
 * callers that there is nothing extra to look for and no `.set(` to trust.
 *
 * One definition, two callers: `core/rules/config.ts` (does this call site set a cookie?)
 * and `idiom.ts` (is this project's cookie API `next/headers`?). Two copies of this rule
 * would be two chances for the finding and the remediation snippet to disagree about what
 * the project writes.
 *
 * The lookbehind, rather than `\b`: `\b` does not fire before an identifier starting with
 * `$` (`$store` — `$` is not a word character), and it does not stop `store.set(` from
 * matching inside `session.store.set(`, where `store` is somebody else's property and not
 * this file's binding at all.
 */
export function cookieStoreSetPattern(source: string): RegExp | undefined {
  const names = cookieStoreBindings(source);
  if (names.length === 0) return undefined;
  // `$` is the only regex metacharacter a JavaScript identifier may contain.
  const alternatives = names.map((name) => name.replace(/\$/g, '\\$')).join('|');
  return new RegExp(String.raw`(?<![A-Za-z0-9_$.])(?:${alternatives})\.set\s*\(`, 'g');
}

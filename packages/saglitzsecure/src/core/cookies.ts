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
//   1. the file mentions `next/headers` at all (an `import` or a `require` — the module
//      specifier is a string literal either way), and
//   2. the identifier is one this file assigns `cookies()` to, with or without `await`.
//
// That is a syntactic binding, not dataflow analysis, and it is not claimed to be one. Both
// tests are run over the RAW SOURCE as text: nothing here parses, so nothing here knows
// whether a line is code, a comment, or the inside of a string. Quoting the module specifier
// rules out English prose that merely mentions `next/headers`; it does NOT rule out a quoted
// specifier sitting in a comment, in a template literal, or in a fixture — including a
// verbatim copy of this repository's own recommended block, which contains both the import
// and the binding. Nor does the file-level module test know WHICH symbol came from where: a
// file importing `headers` from `next/headers` and `cookies` from somewhere else passes it.
//
// Every one of those cases is written into the cookie rule's `limitations` in the terms a
// user would recognise, because the failure they produce is a finding pointing at a `.set(`
// that has nothing to do with cookies, and the user needs to be able to place themselves in
// the disclosure. Block scope is unmodelled for the same reason and disclosed in the same
// clause.
//

/**
 * The module specifier, as it appears in `import { cookies } from 'next/headers'` or in
 * `require('next/headers')`. Quoted deliberately — an unquoted match would fire on prose
 * that merely contains the words — but quoting is the whole of it: this is a text test over
 * the raw file, so a quoted specifier inside a comment or a string literal passes too, and
 * so does an import of a DIFFERENT symbol from the module. See the header note.
 */
const NEXT_HEADERS_MODULE = /['"]next\/headers['"]/;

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
 * Empty for a file that does not reference `next/headers` at all — see the header note:
 * without the module reference, `cookies` could be any local helper.
 */
export function cookieStoreBindings(source: string): string[] {
  if (!NEXT_HEADERS_MODULE.test(source)) return [];
  const names = new Set<string>();
  COOKIES_BINDING.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = COOKIES_BINDING.exec(source)) !== null) names.add(match[1]!);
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

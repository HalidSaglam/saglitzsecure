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
// That is a syntactic binding, not dataflow analysis, and it is not claimed to be one.
//
// Both tests run over source with its COMMENTS AND LITERAL CONTENTS BLANKED
// (`blankCommentsAndLiterals`). Without that step, this tool's own recommended block — which
// contains both the import and the binding — turned any file that merely STORED it in a
// template string, a fixture or a prompt into a candidate for the rule that produced the
// block. A commented-out `// const store = await cookies();` did the same. Blanking is a
// scanner, not a parser: it decides only where a comment or a literal starts and ends, and it
// is length-preserving, so every index into the blanked text is an index into the original.
//
// What it still cannot see, and what the cookie rule's `limitations` therefore say in a
// user's terms:
//
//   - block scope, and reassignment. `let store = await cookies(); store = new Map();` binds
//     and then rebinds in one function; the name is matched across the whole file either way.
//   - which SYMBOL came from the module. `import { headers } from 'next/headers'` beside a
//     `cookies` imported from your own library passes the gate.
//   - a `.set(` written INSIDE a literal. Blanking gates the binding, not the write pattern
//     itself, so if the identifier is genuinely bound elsewhere in the file, an occurrence of
//     `store.set(` inside a string is still a match.
//

/**
 * The module specifier in the position that makes it an IMPORT rather than a mention:
 * `from 'next/headers'`, a bare `import 'next/headers'`, `require('next/headers')`,
 * `import('next/headers')`.
 *
 * Requiring the keyword, not merely the quotes, is the half of the fix that survives
 * blanking: an import specifier is itself a string literal, so `blankCommentsAndLiterals`
 * has to preserve it (see `IMPORT_SPECIFIER_BEFORE`), and "a quoted `next/headers`
 * anywhere" would therefore still have matched the specifier inside a copy of an import
 * statement stored in a single-line string. `from 'next/headers'` in that position does not
 * survive, because the string holding it is not itself an import specifier and its contents
 * are blanked.
 */
const NEXT_HEADERS_IMPORT = /(?:\bfrom|\bimport|\brequire)\s*\(?\s*['"]next\/headers['"]/;

/**
 * What may sit immediately before a string literal whose CONTENTS must be kept. Only an
 * import specifier qualifies: it is the one string in a file whose text is part of the
 * program's structure rather than data. Everything else — including a template literal,
 * which can never be a specifier — has its contents blanked.
 */
const IMPORT_SPECIFIER_BEFORE = /(?:\bfrom|\bimport|\brequire)\s*\(?\s*$/;

/** Where a `'`, `"` or `` ` `` literal beginning at `start` ends, or -1 if it never does. */
function endOfLiteral(source: string, start: number): number {
  const quote = source[start];
  for (let i = start + 1; i < source.length; i += 1) {
    const c = source[i];
    if (c === '\\') { i += 1; continue; }
    if (c === quote) return i;
    // `'` and `"` do not span lines; a newline means the literal was never closed.
    if (c === '\n' && quote !== '`') return -1;
  }
  return -1;
}

/**
 * `source` with every comment, and the CONTENTS of every string and template literal,
 * replaced by spaces — except an import specifier, whose contents are kept so the gate above
 * can still see it. Newlines survive and length is preserved, so line numbers and every
 * index into the result are indices into the original.
 *
 * This is a scanner over five states (code, line comment, block comment, literal, regex
 * literal), not a parser: it never asks what an expression MEANS, only where a comment or a
 * literal starts and stops. That is the whole of the claim.
 *
 * Two known imprecisions, both of which fail towards blanking LESS or towards seeing less,
 * never towards inventing a match:
 *
 *   - `${...}` inside a template literal is blanked along with the rest of the template, so a
 *     binding written inside a template expression is not seen;
 *   - telling a regex literal from a division needs context no scanner has. The rule used
 *     here is the conventional one — a `/` opens a regex unless the last significant
 *     character was an identifier, a number, `)` or `]` — and it is deliberately biased
 *     towards reading `/` as DIVISION when unsure, because mistaking division for a regex
 *     would blank live code.
 */
export function blankCommentsAndLiterals(source: string): string {
  const out = source.split('');
  const blank = (from: number, to: number): void => {
    for (let k = from; k < to; k += 1) if (out[k] !== '\n') out[k] = ' ';
  };

  let i = 0;
  let lastSignificant = '';
  while (i < source.length) {
    const c = source[i]!;
    const next = source[i + 1];

    if (c === '/' && next === '/') {
      let j = i + 2;
      while (j < source.length && source[j] !== '\n') j += 1;
      blank(i, j);
      i = j;
      continue;
    }

    if (c === '/' && next === '*') {
      let j = i + 2;
      while (j + 1 < source.length && !(source[j] === '*' && source[j + 1] === '/')) j += 1;
      const end = Math.min(source.length, j + 2);
      blank(i, end);
      i = end;
      continue;
    }

    if (c === '/' && !/[A-Za-z0-9_$)\]]/.test(lastSignificant)) {
      let j = i + 1;
      let inClass = false;
      let closed = false;
      while (j < source.length) {
        const d = source[j]!;
        if (d === '\\') { j += 2; continue; }
        if (d === '\n') break;
        if (d === '[') inClass = true;
        else if (d === ']') inClass = false;
        else if (d === '/' && !inClass) { closed = true; j += 1; break; }
        j += 1;
      }
      if (closed) {
        blank(i, j);
        i = j;
        lastSignificant = '/';
        continue;
      }
      // Never closed on this line: it was a division after all. Fall through.
    }

    if (c === "'" || c === '"' || c === '`') {
      const end = endOfLiteral(source, i);
      if (end < 0) {
        // An unterminated literal means the file does not parse. Blanking the remainder
        // loses findings; keeping it would let unquoted prose act as code. Lose the findings.
        blank(i, source.length);
        break;
      }
      const keep = c !== '`' && IMPORT_SPECIFIER_BEFORE.test(source.slice(Math.max(0, i - 64), i));
      // The quotes themselves stay, so the shape of the line survives for anything reading it.
      if (!keep) blank(i + 1, end);
      i = end + 1;
      lastSignificant = c;
      continue;
    }

    if (!/\s/.test(c)) lastSignificant = c;
    i += 1;
  }

  return out.join('');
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
  // Both tests run on the blanked text: a binding that lives in a comment or inside a
  // literal is not a binding, and the module gate must not be satisfied by a copy of an
  // import statement stored as data.
  const code = blankCommentsAndLiterals(source);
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

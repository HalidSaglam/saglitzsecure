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
// And it fails in the other direction too, which the rule's `limitations` now says out loud:
// a file whose quotes or backticks cannot be paired may not be searched for the two-step form
// at all. That is a lost finding, not an invented one, and `blankCommentsAndLiterals` is
// written to keep the loss local — see the note on its fail-safe.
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

/** Where a `'` or `"` literal beginning at `start` ends, or -1 if it never does. */
function endOfQuoted(source: string, start: number): number {
  const quote = source[start];
  for (let i = start + 1; i < source.length; i += 1) {
    const c = source[i];
    if (c === '\\') { i += 1; continue; }
    if (c === quote) return i;
    // `'` and `"` do not span lines; a newline means the literal was never closed.
    if (c === '\n') return -1;
  }
  return -1;
}

/**
 * Where the template literal beginning at `start` ends, or -1 if it never does.
 *
 * `${...}` is not skipped by looking for the next `}` — an interpolation is CODE, and code
 * contains braces, strings and further templates. Without a depth counter one level of
 * nesting was enough to pair the wrong backticks, which silently defeated the whole point
 * of blanking: wrapping an embedded example in `` `wrap ${ `…` } end` `` made it visible
 * again. `endOfInterpolation` and this function are mutually recursive for that reason, and
 * both are bounded by the length of the source.
 */
function endOfTemplate(source: string, start: number): number {
  let i = start + 1;
  while (i < source.length) {
    const c = source[i];
    if (c === '\\') { i += 2; continue; }
    if (c === '`') return i;
    if (c === '$' && source[i + 1] === '{') {
      const after = endOfInterpolation(source, i + 1);
      if (after < 0) return -1;
      i = after;
      continue;
    }
    i += 1;
  }
  return -1;
}

/** The index just past the `}` closing the interpolation whose `{` is at `braceIndex`, or -1. */
function endOfInterpolation(source: string, braceIndex: number): number {
  let depth = 0;
  let i = braceIndex;
  while (i < source.length) {
    const c = source[i];
    if (c === '{') { depth += 1; i += 1; continue; }
    if (c === '}') {
      depth -= 1;
      i += 1;
      if (depth === 0) return i;
      continue;
    }
    if (c === '`') {
      const close = endOfTemplate(source, i);
      if (close < 0) return -1;
      i = close + 1;
      continue;
    }
    if (c === "'" || c === '"') {
      const close = endOfQuoted(source, i);
      // An unpaired quote inside an interpolation is text, not a reason to give up: the
      // same fail-safe rule the main scanner uses.
      i = close < 0 ? i + 1 : close + 1;
      continue;
    }
    if (c === '/' && source[i + 1] === '/') {
      while (i < source.length && source[i] !== '\n') i += 1;
      continue;
    }
    if (c === '/' && source[i + 1] === '*') {
      let j = i + 2;
      while (j + 1 < source.length && !(source[j] === '*' && source[j + 1] === '/')) j += 1;
      i = Math.min(source.length, j + 2);
      continue;
    }
    i += 1;
  }
  return -1;
}

/**
 * Keywords after which a `/` opens a REGULAR EXPRESSION, never a division. Without these the
 * previous-token test sees only the last character, so the `n` of `return` looks exactly like
 * the `n` of a variable called `n` — and `return /['"]/;` was read as division, leaving two
 * unpaired quotes behind. Differential fuzzing against TypeScript's own scanner found this on
 * real published code (`esbuild/install.js`: `return /\byarn\//.test(ua)`).
 */
const KEYWORD_BEFORE_REGEX =
  /^(?:return|typeof|case|in|of|instanceof|new|delete|void|yield|await)$/;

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
 * WHICH WAY IT FAILS, stated honestly because an earlier version of this comment claimed a
 * bias the code did not have. Every remaining imprecision loses SIGHT of a binding; none of
 * them invents one that the un-blanked text would not also have produced:
 *
 *   - `${...}` inside a template literal is blanked along with the rest of the template, so a
 *     binding written inside a template expression is not seen;
 *   - telling a regex literal from a division needs context no scanner has. The rule is the
 *     conventional one — a `/` opens a regex unless the previous token was an identifier, a
 *     number, `)` or `]`, with the keyword list above carved back out — and it stays biased
 *     towards reading `/` as DIVISION when unsure, because mistaking division for a regex
 *     would blank live code. A `)` is still read as division (`if (x) /re/.test(s)` is the
 *     case this gets wrong), which is survivable only because of the next point.
 *   - a quote or backtick that never finds its partner is treated as ORDINARY TEXT and the
 *     scan resumes at the next character. It used to blank the remainder of the file, which
 *     meant one apostrophe in one JSX sentence — `<p>You're signed out.</p>` — erased every
 *     binding below it. Resuming can leave a literal un-blanked; that is the pre-blanking
 *     behaviour, which is exactly the bound worth holding.
 */
export function blankCommentsAndLiterals(source: string): string {
  const out = source.split('');
  const blank = (from: number, to: number): void => {
    for (let k = from; k < to; k += 1) if (out[k] !== '\n') out[k] = ' ';
  };

  const isWordChar = (c: string): boolean => /[A-Za-z0-9_$]/.test(c);

  let i = 0;
  let lastSignificant = '';
  let lastSignificantAt = -1;

  /** The whole identifier ending at the last significant character, or '' if it is not one. */
  const previousWord = (): string => {
    if (lastSignificantAt < 0 || !isWordChar(source[lastSignificantAt]!)) return '';
    let k = lastSignificantAt;
    while (k > 0 && isWordChar(source[k - 1]!)) k -= 1;
    return source.slice(k, lastSignificantAt + 1);
  };

  const note = (index: number): void => {
    lastSignificant = source[index]!;
    lastSignificantAt = index;
  };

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

    if (c === '/') {
      const divides =
        /[A-Za-z0-9_$)\]]/.test(lastSignificant) && !KEYWORD_BEFORE_REGEX.test(previousWord());
      if (!divides) {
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
          note(j - 1);
          i = j;
          continue;
        }
        // Never closed on this line: it was a division after all. Fall through.
      }
    }

    if (c === "'" || c === '"' || c === '`') {
      const end = c === '`' ? endOfTemplate(source, i) : endOfQuoted(source, i);
      if (end < 0) {
        // FAIL SAFE. An unpaired quote is text — an apostrophe in JSX, a stray backtick in a
        // half-written file. Blanking the rest of the file from here is the one failure that
        // can lose a real finding without limit, so it is not done: the character is passed
        // over and scanning continues.
        note(i);
        i += 1;
        continue;
      }
      const keep = c !== '`' && IMPORT_SPECIFIER_BEFORE.test(source.slice(Math.max(0, i - 64), i));
      // The quotes themselves stay, so the shape of the line survives for anything reading it.
      if (!keep) blank(i + 1, end);
      note(end);
      i = end + 1;
      continue;
    }

    if (!/\s/.test(c)) note(i);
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

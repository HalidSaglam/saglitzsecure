import { cookieStoreSetPattern } from '../cookies.js';
import type { Rule } from '../registry.js';
import { evidenceAt } from '../text.js';

const ALLOW_ORIGIN_WILDCARD =
  /Access-Control-Allow-Origin['"]?\s*[,:]\s*['"]\*['"]|\borigin\s*:\s*['"]\*['"]/;

/**
 * Reflecting the request's own Origin opens the same door as `*`, except that it
 * also works alongside credentials — which is where the real danger is. In the
 * `cors` package, `origin: true` means exactly this, and in the wild it is the
 * most common spelling of the mistake.
 */
const ALLOW_ORIGIN_REFLECTED =
  /Access-Control-Allow-Origin['"]?\s*[,:]\s*(?:req|request|ctx)\b[^,;\n)]*origin|\borigin\s*:\s*true\b/i;

const ALLOW_CREDENTIALS =
  /Access-Control-Allow-Credentials['"]?\s*[,:]\s*['"]?true['"]?|\bcredentials\s*:\s*true\b/i;

const corsWildcardWithCredentials: Rule = {
  id: 'config/cors-wildcard-with-credentials',
  title: 'CORS: every origin allowed while credentials are also sent',
  scope: 'web',
  requires: ['text'],
  knowledgeId: 'web/cors-and-cross-origin',
  cwe: ['CWE-942'],
  asvs: ['V3.4.2', 'V3.5.2'],
  run(ctx) {
    for (const file of ctx.files) {
      if (!ALLOW_CREDENTIALS.test(file.source)) continue;

      const wildcard = file.source.search(ALLOW_ORIGIN_WILDCARD);
      const reflected = file.source.search(ALLOW_ORIGIN_REFLECTED);
      const at = wildcard >= 0 ? wildcard : reflected;
      if (at < 0) continue;

      const credentialsAt = file.source.search(ALLOW_CREDENTIALS);

      // The pair within one expression is an observation; the pair at opposite
      // ends of a file is an inference. The rule cannot report both with the
      // same confidence.
      const correlated = Math.abs(credentialsAt - at) <= 400;

      const originEvidence = evidenceAt(file.path, file.source, at,
        wildcard >= 0
          ? 'The origin is opened up to `*` and credentials are enabled in the same file.'
          : "The origin is reflected from the request's own Origin header and credentials are enabled.");
      const credentialsEvidence = evidenceAt(file.path, file.source, credentialsAt,
        'Credentials are enabled here.');

      ctx.report({
        ruleId: corsWildcardWithCredentials.id,
        title: corsWildcardWithCredentials.title,
        severity: 'critical',
        confidence: correlated ? 'certain' : 'firm',
        evidence: [originEvidence, credentialsEvidence],
        cwe: corsWildcardWithCredentials.cwe,
        asvs: corsWildcardWithCredentials.asvs,
        knowledgeId: corsWildcardWithCredentials.knowledgeId,
        remediationHint:
          'Pin the allowed origins to an explicit list and validate the incoming `Origin` ' +
          'against it; send no CORS header at all when it does not match. If you do not need ' +
          'credentials, turn the `credentials` option off — then `*` is safe.',
        scope: 'web',
        limitations: [
          'This finding is file-scoped: the two settings were found in the same file, but they may not belong to the same endpoint.',
          'The `credentials: true` spelling can also come from a client-side request option; the finding shows both locations, so check both.',
        ],
      });
    }
  },
};

/**
 * The write-site spellings that stand on their own — each one names the cookie API in the
 * call itself, so no other line in the file has to be consulted.
 *
 * `cookies().set(` stays even though it no longer works on Next.js 15+ (`cookies()` returns
 * a Promise there): Next.js 13 and 14 codebases are still being scanned, and dropping the
 * spelling would trade one blind spot for another. `(await cookies()).set(` is the
 * self-contained form of the modern API, and Next's reference page writes it that way.
 *
 * A `g` regex carries mutable state (`lastIndex`), so this is the SOURCE and each use
 * compiles its own — the rule now builds a per-file pattern from it.
 */
const COOKIE_WRITE_SOURCE = [
  String.raw`\b(?:res|reply|response)\.cookie\s*\(`,
  String.raw`\bcookies\(\)\.set\s*\(`,
  String.raw`\(\s*await\s+cookies\s*\(\s*\)\s*\)\.set\s*\(`,
  String.raw`\bcookieStore\.set\s*\(`,
  String.raw`\b(?:res|reply|response)\.cookies\.set\s*\(`,
  String.raw`\bsetCookie\s*\(`,
].join('|');

/**
 * The spellings above, plus — for a file that binds `cookies()` to a name — `<binding>.set(`.
 * That is the two-step form Next.js documents and this repository's own knowledge document
 * recommends, and it is the only correct one since Next.js 15.
 *
 * A bare `.set(` is never enough; see `core/cookies.ts` for what earns the match and what
 * it deliberately cannot see. A file that binds nothing gets exactly the pattern that was
 * here before, so no existing behaviour moves.
 *
 * Ordering note: when a file names its binding `cookieStore` — which is what Next's own
 * examples call it — both the static alternative and the bound one describe the same
 * offset. Alternation takes the first that matches at a position and `exec` then advances
 * past it, so the call is still one site and one finding.
 */
function cookieWritePattern(source: string): RegExp {
  const bound = cookieStoreSetPattern(source);
  return new RegExp(bound === undefined ? COOKIE_WRITE_SOURCE : `${COOKIE_WRITE_SOURCE}|${bound.source}`, 'g');
}

const SET_COOKIE_HEADER = /['"]Set-Cookie['"]\s*,/g;

/**
 * The one expression this rule reads as a `secure: true` rather than as a value it cannot
 * evaluate — and the reason it is here is not convenience.
 *
 * `doctrine/session-and-cookies` names this exact form as the CORRECT answer to "`secure`
 * breaks my development environment": *"Making it conditional on the environment
 * (`process.env.NODE_ENV === 'production'`) is the right approach; deleting the flag from
 * the code altogether leaves production exposed too."* The document's own Next.js block —
 * the block `remediation_plan` hands the user as the safe code to paste — is written that
 * way. A scanner that then reports that code as a problem the user cannot resolve (the only
 * way to silence it would be to ignore its own advice and hard-code `true`) is not being
 * careful, it is being incoherent.
 *
 * This is an EXACT form, not a similarity test: the comparison operand must be the literal
 * `'production'` and the subject must be `process.env.NODE_ENV`, in either order. Nothing
 * else qualifies — `NODE_ENV !== 'development'` is a different claim (it is also true under
 * `test`), and a variable named `isProd` says nothing a reader of this file can check.
 * Everything else that is not a literal `true` stays UNKNOWN, which is what `tentative` is
 * for.
 *
 * It applies to `secure` alone. `httpOnly: process.env.NODE_ENV === 'production'` is not
 * the same thing gated the same way — there is no environment in which a session cookie
 * should be readable by JavaScript — so it stays unknown.
 *
 * It also applies at OBJECT sites alone, which is why it is a separate field of the table
 * rather than another alternative inside `satisfied` — see `satisfiedByExpression` below.
 */
const ENVIRONMENT_GATED_PRODUCTION = String.raw`(?:process\.env\.NODE_ENV\s*={2,3}\s*['"]production['"]|['"]production['"]\s*={2,3}\s*process\.env\.NODE_ENV)`;

/**
 * A cookie option has THREE states in source, not two, and collapsing the third into
 * either of the others is a defect that has now been paid for in both directions:
 *
 *   - `satisfied` — a literal the reader of this file can check. Say nothing.
 *   - `missing`   — the key is absent, or written as a literal `false`. A literal `false`
 *                   is a DECISION, not an unknown, so it is reported exactly like an
 *                   absent key: at the rule's normal confidence.
 *   - `unknown`   — the key is there and its value is computed (`secure: isProd`,
 *                   `sameSite: mode`). This tool does not evaluate expressions. Reporting
 *                   it as missing declares a cookie insecure on no evidence; treating it
 *                   as satisfied hides a real `secure: false` behind one indirection.
 *                   It is reported at `tentative` — the confidence level this product
 *                   already uses for "the engine could not see" — which by default does
 *                   not close the CI gate (`--fail-on-tentative` opts in).
 *
 * Why `sameSite` gets the same treatment even though it was already presence-only: that
 * spelling made `sameSite: false` — which in Express means "do not send the attribute at
 * all" — read as hardened. One row of this table saying "present is enough" while the other
 * two demanded a literal was not a deliberate distinction; it was the same conflation
 * pointing the other way. It now satisfies on the values that actually set the attribute
 * (`'lax'`/`'strict'`/`'none'`, and `true`, which Express maps to `Strict`), reports
 * `false`, and leaves a computed value unknown. This TIGHTENS the rule: `sameSite: false`
 * used to pass silently and no longer does.
 *
 * `header` is the raw `Set-Cookie` spelling and has only two states: an attribute in a
 * string literal is written or it is not. There is no expression to fail to evaluate.
 */
interface CookieFlag {
  key: 'httpOnly' | 'secure' | 'sameSite';
  /** The option is written at all, whatever its value. */
  present: RegExp;
  /** The option's value is a LITERAL that satisfies it. Safe to test at any kind of site. */
  satisfied: RegExp;
  /**
   * An EXPRESSION this rule is willing to read as satisfying the flag.
   *
   * WHAT KEEPS THIS OFF HEADER SITES IS `stateOf`'S `isHeader` EARLY RETURN, not this field.
   * Since each site kind gained its own branch, a header site reaches no object pattern at
   * all, so merging this back into `satisfied` would leave the suite green. The split is
   * kept for two smaller reasons and it is worth being accurate about which: it names a real
   * distinction — a literal any reader can check, against an expression this rule has decided
   * to trust — and it keeps the shape that made the bug visible. Fix round 1 folded
   * `ENVIRONMENT_GATED_PRODUCTION` into `satisfied` while `satisfied` was still tested at
   * header sites, and a neighbouring `secure: process.env.NODE_ENV === 'production'` began
   * silencing a flagless raw `Set-Cookie`. The fence that would have prevented that is now
   * the early return; this field is documentation, and should not be mistaken for the guard.
   */
  satisfiedByExpression?: RegExp;
  /** The option's value is a literal `false` — a decision, not an unknown. */
  disabled: RegExp;
  /** The raw `Set-Cookie` attribute spelling. */
  header: RegExp;
}

const FLAGS: readonly CookieFlag[] = [
  {
    key: 'httpOnly',
    present: /\bhttpOnly\s*:/i,
    satisfied: /\bhttpOnly\s*:\s*true\b/i,
    disabled: /\bhttpOnly\s*:\s*false\b/i,
    header: /;\s*HttpOnly\b/i,
  },
  {
    key: 'secure',
    present: /\bsecure\s*:/i,
    satisfied: /\bsecure\s*:\s*true\b/i,
    satisfiedByExpression:
      new RegExp(String.raw`\bsecure\s*:\s*${ENVIRONMENT_GATED_PRODUCTION}`, 'i'),
    disabled: /\bsecure\s*:\s*false\b/i,
    header: /;\s*Secure\b/i,
  },
  {
    key: 'sameSite',
    present: /\bsameSite\s*:/i,
    satisfied: /\bsameSite\s*:\s*(?:true\b|['"](?:lax|strict|none)['"])/i,
    disabled: /\bsameSite\s*:\s*false\b/i,
    header: /;\s*SameSite\s*=/i,
  },
];

type FlagState = 'satisfied' | 'missing' | 'unknown';

/**
 * Which of the three states this flag is in at this write site.
 *
 * EACH SITE KIND IS JUDGED BY ITS OWN SPELLINGS, AND ONLY BY THOSE. Until this round every
 * site was tested against both — a header site against the object patterns and an object
 * site against the header patterns — and the history says that was never a decision. It
 * arrived in the rule's first commit with no comment, in a rule where every other choice
 * acquired one; the review round that rewrote BOTH slices (`e270fef`, 600 → 4000 and the
 * unbalanced-call refusal) walked past it and justified everything it did touch; and no
 * spec, log or report mentions it.
 *
 * The structural argument settles it. The object patterns (`\bhttpOnly\s*:\s*true\b`) cannot
 * occur inside a `Set-Cookie` string value, and the header patterns (`;\s*HttpOnly\b`) cannot
 * occur inside a JavaScript options object. So in every well-formed case the cross-check was
 * a NO-OP: the only way it could ever change an answer was for a slice to contain text that
 * did not belong to its site — which is to say, only when the window had over-reached. A
 * check that does nothing when things are right and speaks only when they are wrong is not a
 * defence. Paired with the header path's fixed 600-character lookahead it silently cleared a
 * flagless session cookie whenever an unrelated object literal sat near it.
 *
 * The window is fixed too (`argumentExpression`), so a header site's slice is now the value
 * expression itself. Both halves of the fix are needed: narrowing the window without dropping
 * the cross-check would still read an options object concatenated into the value, and
 * dropping the cross-check without narrowing the window would still let a `; HttpOnly` from
 * the next statement count.
 */
function stateOf(flag: CookieFlag, site: { slice: string; isHeader: boolean }): FlagState {
  // A raw `Set-Cookie` attribute is written in the string or it is not. There is no value
  // to fail to evaluate, so there is no third state on this side.
  if (site.isHeader) return flag.header.test(site.slice) ? 'satisfied' : 'missing';

  if (flag.satisfied.test(site.slice)) return 'satisfied';
  if (flag.satisfiedByExpression?.test(site.slice) === true) return 'satisfied';
  // A literal `false` is an answer, not a silence.
  if (flag.disabled.test(site.slice)) return 'missing';
  if (flag.present.test(site.slice)) return 'unknown';
  return 'missing';
}

/** Cookie names that carry a session — a missing flag on one of these is session theft. */
const SESSION_COOKIE_NAME = /\b(?:session|sess|sid|token|auth|jwt|refresh|csrf|remember)\b/i;

const MAX_ARGUMENT_SLICE = 4000;

/**
 * Extracts the write call's argument list by balancing parentheses. If it cannot
 * balance them it returns `undefined` and the rule DOES NOT REPORT that call.
 *
 * Saying "no flags" on the basis of a truncated slice means declaring a safe
 * cookie — one with every flag set — insecure, which is the most expensive
 * mistake a security tool can make. Failing to see something is not absence.
 */
function argumentSlice(source: string, openParenIndex: number): string | undefined {
  let depth = 0;
  const end = Math.min(source.length, openParenIndex + MAX_ARGUMENT_SLICE);
  for (let i = openParenIndex; i < end; i += 1) {
    const c = source[i];
    if (c === '(') depth += 1;
    else if (c === ')') {
      depth -= 1;
      if (depth === 0) return source.slice(openParenIndex, i + 1);
    }
  }
  return undefined;
}

/**
 * The `Set-Cookie` VALUE expression: everything from `start` up to the top-level `,` that
 * ends the argument or the `)` that closes the enclosing call, whichever comes first.
 *
 * This replaces a fixed 600-character lookahead, and the fixed window was the whole of the
 * bug. It ran past the end of the string into whatever code followed, so a flagless
 * `res.setHeader('Set-Cookie', 'session=abc; Path=/')` scanned CLEAN whenever an unrelated
 * object literal carrying `httpOnly`/`secure`/`sameSite` happened to sit within 600
 * characters of it — a silent false negative on session theft, decided by the neighbours.
 *
 * String contents are skipped wholesale, so a `)` or a `,` inside the cookie string does not
 * end the expression, and the 4000-character cap is the same one `argumentSlice` uses. Like
 * `argumentSlice`, it returns `undefined` rather than a truncation when it cannot delimit
 * the expression: the header path used to truncate silently at 600 characters, which is the
 * defect that once reported fully-hardened object calls as missing every flag, still live on
 * this side.
 */
function argumentExpression(source: string, start: number): string | undefined {
  let depth = 0;
  const end = Math.min(source.length, start + MAX_ARGUMENT_SLICE);
  let i = start;
  while (i < end) {
    const c = source[i];
    if (c === "'" || c === '"' || c === '`') {
      let j = i + 1;
      let closed = false;
      while (j < end) {
        if (source[j] === '\\') { j += 2; continue; }
        if (source[j] === c) { closed = true; break; }
        if (source[j] === '\n' && c !== '`') break;
        j += 1;
      }
      if (!closed) return undefined;
      i = j + 1;
      continue;
    }
    if (c === '(' || c === '[' || c === '{') { depth += 1; i += 1; continue; }
    if (c === ')' || c === ']' || c === '}') {
      // Depth 0 and a `)` is the call's own closing parenthesis: the argument ends here.
      if (depth === 0) return c === ')' ? source.slice(start, i) : undefined;
      depth -= 1;
      i += 1;
      continue;
    }
    if (c === ',' && depth === 0) return source.slice(start, i);
    i += 1;
  }
  return undefined;
}

/**
 * The cookie name is read only from the FIRST argument. Accepting any string
 * literal in the slice would, in a call whose name is a variable, mistake the
 * cookie's VALUE for its name — and silently skip the cautious `high` default
 * that applies when the name cannot be read.
 *
 * The object form (`cookies().set({ name: 's', … })`) carries no string literal
 * in first position; there too `undefined` is returned and the severity falls
 * back to `high`. That is a safer outcome than misreading the name.
 */
const FIRST_STRING_ARGUMENT = /^\(\s*(['"`])([^'"`\n]*)\1/;

/** The `Set-Cookie` header's value is the string literal at the very start of the slice. */
const FIRST_STRING_VALUE = /^\s*(['"`])([^'"`\n]*)\1/;

function cookieNameFrom(site: { slice: string; isHeader: boolean }): string | undefined {
  const pattern = site.isHeader ? FIRST_STRING_VALUE : FIRST_STRING_ARGUMENT;
  const match = pattern.exec(site.slice);
  if (match === null) return undefined;
  const content = match[2] ?? '';
  return site.isHeader ? content.split('=')[0] : content;
}

const cookieFlags: Rule = {
  id: 'config/cookie-missing-secure-httponly-samesite',
  title: 'Cookie security flags missing',
  scope: 'web',
  requires: ['text'],
  knowledgeId: 'doctrine/session-and-cookies',
  cwe: ['CWE-1004', 'CWE-614'],
  asvs: ['V3.3.1', 'V3.3.4', 'V3.3.2'],
  run(ctx) {
    for (const file of ctx.files) {
      const sites: Array<{ index: number; slice: string; isHeader: boolean }> = [];

      const writes = cookieWritePattern(file.source);
      let write: RegExpExecArray | null;
      while ((write = writes.exec(file.source)) !== null) {
        // Every alternative ends with its own `(`, so the last character of the
        // match is the call's opening parenthesis. Searching with `indexOf`
        // would, in spellings that carry an empty parenthesis pair INSIDE the
        // match such as `cookies()`, latch onto that empty pair — which is why
        // the position is derived from the match itself.
        const paren = write.index + write[0].length - 1;
        const slice = argumentSlice(file.source, paren);
        // A call that cannot be balanced (or that exceeds 4000 characters)
        // cannot be seen; no judgement is made about what cannot be seen.
        if (slice === undefined) continue;
        sites.push({ index: write.index, slice, isHeader: false });
      }

      SET_COOKIE_HEADER.lastIndex = 0;
      let header: RegExpExecArray | null;
      while ((header = SET_COOKIE_HEADER.exec(file.source)) !== null) {
        const valueStart = header.index + header[0].length;
        // The VALUE, delimited by the call that contains it — not a fixed window into
        // whatever code happens to follow. See `argumentExpression`.
        const value = argumentExpression(file.source, valueStart);
        // A value that cannot be delimited cannot be seen, exactly as for an unbalanced
        // object call: no judgement is made about what cannot be seen.
        if (value === undefined) continue;
        // If the value does not start with a string literal (a helper function,
        // a variable), its contents cannot be seen; no judgement is made about
        // what cannot be seen.
        if (!/^\s*(['"`])[^'"`\n]*=/.test(value)) continue;
        sites.push({ index: header.index, slice: value, isHeader: true });
      }

      for (const site of sites) {
        const states = FLAGS.map((flag) => ({ key: flag.key, state: stateOf(flag, site) }));
        const missing = states.filter((f) => f.state === 'missing').map((f) => f.key);
        const undetermined = states.filter((f) => f.state === 'unknown').map((f) => f.key);

        if (missing.length === 0 && undetermined.length === 0) continue;

        const name = cookieNameFrom(site);
        // When the name cannot be read, the cautious direction is `high`: we do
        // not know that the cookie carries no session, and assuming it does not
        // would be an error in the wrong direction.
        const severity = name === undefined || SESSION_COOKIE_NAME.test(name) ? 'high' : 'medium';

        // Severity says what it would cost if the flag really is absent; confidence says
        // whether it is. They are separate axes and this rule now uses both. A finding made
        // up ONLY of flags whose value could not be evaluated is not the claim "this cookie
        // is insecure" — it is the claim "this tool could not tell", and `tentative` is the
        // word this product already uses for that (see `header/*`). One genuinely absent
        // flag alongside them is still a `firm` finding: the certainty about THAT flag is
        // not diluted by the uncertainty about another.
        const confidence = missing.length === 0 ? 'tentative' : 'firm';

        const note = [
          missing.length > 0 ? `Missing flags: ${missing.join(', ')}.` : undefined,
          undetermined.length > 0
            ? `Set from a computed value, which this tool does not evaluate — not determined: ` +
              `${undetermined.join(', ')}.`
            : undefined,
        ].filter((part) => part !== undefined).join(' ');

        ctx.report({
          ruleId: cookieFlags.id,
          title: cookieFlags.title,
          severity,
          confidence,
          evidence: [evidenceAt(file.path, file.source, site.index, note)],
          cwe: cookieFlags.cwe,
          asvs: cookieFlags.asvs,
          knowledgeId: cookieFlags.knowledgeId,
          remediationHint:
            'Add `httpOnly: true` (JavaScript cannot read it), `secure: true` (HTTPS only) and ' +
            '`sameSite: "lax"` or `"strict"` (CSRF defence) to session cookies. If a cookie used ' +
            'in a third-party context needs `sameSite: "none"`, then `secure` is mandatory.' +
            (undetermined.length === 0
              ? ''
              : ' The flags named as not determined are set from an expression rather than a ' +
                'literal: read that expression and confirm it is true wherever the cookie is ' +
                'sent over the network. `secure: process.env.NODE_ENV === \'production\'` is ' +
                'recognised and needs no change.'),
          scope: 'web',
          limitations: [
            'The flags are looked for in this call\'s argument list; if they are added centrally in a shared helper, they cannot be seen.',
            'A very long call expression (more than 4000 characters) cannot be parsed and is not reported.',
            'If the `Set-Cookie` value comes from a helper function, its contents cannot be seen and it is not reported.',
            'A raw `Set-Cookie` is judged only by the attributes written in its own value expression, and a cookie call only by the options in its own argument list. Neither can be satisfied by the other, and neither can be satisfied by a neighbouring statement.',
            'A flag whose value is an expression rather than a literal is reported as NOT DETERMINED, at `tentative` confidence — this tool does not evaluate expressions. The one exception is `secure: process.env.NODE_ENV === \'production\'` (in either operand order), which is read as satisfied. A literal `false` is not an unknown: it is reported as missing.',
            'For the Next.js two-step form (`const store = await cookies()` then `store.set(...)`), the import of `next/headers` and the binding line are both matched as TEXT. Nothing is parsed. The one exception is that a line whose first characters are `//` is ignored, so a commented-out binding does not count — but a `//` comment that FOLLOWS code on the same line, a block comment, a string and a template literal are all read as though they were code. A file that stores an example of the two-step form as data — including a verbatim copy of the safe block this tool itself hands out — is therefore a candidate for this finding.',
            'Nor can it separate live code from live code. The binding is matched by NAME across the whole file, with no understanding of block scope: a DIFFERENT `store` in another function — or the same one after it has been reassigned (`let store = await cookies(); store = new Map();`) — is read as a cookie write too, whether it is a `Map`, a cache or anything else with a `.set` method. And the import test does not know which SYMBOL came from the module, so `import { headers } from \'next/headers\'` beside a `cookies` imported from your own library satisfies it.',
            'Each of the two limitations above makes this rule say something about code that is not cookie code; neither of them can make it stay quiet. If a finding points at a `.set(...)` call that has nothing to do with cookies, that is why: nothing was evaluated, and two pieces of text were found in one file.',
            'The import test CAN make it stay quiet, and this is the one way it does. The specifier has to follow `from`, `import` or `require` with nothing but whitespace and BLOCK comments in between, so a genuine import written any other way is not recognised and the two-step form is not looked for in that file at all. Thirteen of fifteen spellings tested are recognised, including a `/* … */` magic comment inside a dynamic `import(...)`. The two known misses: a LINE comment between the keyword and the specifier, with the specifier on the next line — tolerating that needs a variable-length pattern that made this check exponential on ordinary files, so it is deliberately not tolerated; and an indirection through a variable — `const req = createRequire(import.meta.url);` then `req(\'next/headers\')` — where the keyword is nowhere near the specifier and recognising it would mean tracking what `req` was bound to. The other cookie spellings — `res.cookie`, `cookies().set`, `cookieStore.set` and the rest — do not go through this test and are unaffected.',
            'A cookie store obtained some other way — destructured, passed in as a parameter, or returned by your own wrapper around `cookies()` — is not recognised, and its `.set(...)` calls are not reported.',
          ],
        });
      }
    }
  },
};

export const configRules: Rule[] = [corsWildcardWithCredentials, cookieFlags];

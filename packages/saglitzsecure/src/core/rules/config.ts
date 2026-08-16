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

const COOKIE_WRITE =
  /\b(?:res|reply|response)\.cookie\s*\(|\bcookies\(\)\.set\s*\(|\bcookieStore\.set\s*\(|\b(?:res|reply|response)\.cookies\.set\s*\(|\bsetCookie\s*\(/g;

const SET_COOKIE_HEADER = /['"]Set-Cookie['"]\s*,/g;

const FLAGS = [
  { key: 'httpOnly', object: /\bhttpOnly\s*:\s*true\b/i, header: /;\s*HttpOnly\b/i },
  { key: 'secure', object: /\bsecure\s*:\s*true\b/i, header: /;\s*Secure\b/i },
  { key: 'sameSite', object: /\bsameSite\s*:/i, header: /;\s*SameSite\s*=/i },
] as const;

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

      COOKIE_WRITE.lastIndex = 0;
      let write: RegExpExecArray | null;
      while ((write = COOKIE_WRITE.exec(file.source)) !== null) {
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
        const ahead = file.source.slice(valueStart, valueStart + 600);
        // If the value does not start with a string literal (a helper function,
        // a variable), its contents cannot be seen; no judgement is made about
        // what cannot be seen.
        if (!/^\s*(['"`])[^'"`\n]*=/.test(ahead)) continue;
        sites.push({ index: header.index, slice: ahead, isHeader: true });
      }

      for (const site of sites) {
        const missing = FLAGS.filter((flag) =>
          !(site.isHeader ? flag.header : flag.object).test(site.slice) &&
          !(site.isHeader ? flag.object : flag.header).test(site.slice),
        ).map((flag) => flag.key);

        if (missing.length === 0) continue;

        const name = cookieNameFrom(site);
        // When the name cannot be read, the cautious direction is `high`: we do
        // not know that the cookie carries no session, and assuming it does not
        // would be an error in the wrong direction.
        const severity = name === undefined || SESSION_COOKIE_NAME.test(name) ? 'high' : 'medium';

        ctx.report({
          ruleId: cookieFlags.id,
          title: cookieFlags.title,
          severity,
          confidence: 'firm',
          evidence: [evidenceAt(file.path, file.source, site.index,
            `Missing flags: ${missing.join(', ')}.`)],
          cwe: cookieFlags.cwe,
          asvs: cookieFlags.asvs,
          knowledgeId: cookieFlags.knowledgeId,
          remediationHint:
            'Add `httpOnly: true` (JavaScript cannot read it), `secure: true` (HTTPS only) and ' +
            '`sameSite: "lax"` or `"strict"` (CSRF defence) to session cookies. If a cookie used ' +
            'in a third-party context needs `sameSite: "none"`, then `secure` is mandatory.',
          scope: 'web',
          limitations: [
            'The flags are looked for in this call\'s argument list; if they are added centrally in a shared helper, they cannot be seen.',
            'A very long call expression (more than 4000 characters) cannot be parsed and is not reported.',
            'If the `Set-Cookie` value comes from a helper function, its contents cannot be seen and it is not reported.',
          ],
        });
      }
    }
  },
};

export const configRules: Rule[] = [corsWildcardWithCredentials, cookieFlags];

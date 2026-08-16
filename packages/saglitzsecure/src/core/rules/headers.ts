import { configAnchor } from '../anchor.js';
import { effectiveDirective, extractHeaders, parseCsp, type HeaderName } from '../headers.js';
import type { Rule, RuleContext } from '../registry.js';
import { evidenceAt } from '../text.js';

/**
 * The absence of a header is inferred from the local configuration. A CDN or
 * reverse proxy may be adding it, and this tool cannot look there — so "missing"
 * findings are `tentative` and say what they could not see (spec §5.1). A
 * "present" finding, by contrast, is seen directly in the source: `certain`.
 */
const CANNOT_SEE_RUNTIME = [
  'This audit makes no network requests. If the header is added by a CDN, reverse proxy or hosting platform, it cannot be seen here.',
  'Only recognised configuration forms are read: Next.js `headers()`, `vercel.json`, `_headers`, `netlify.toml`, middleware/proxy `set`/`setHeader`/`header` calls, and `helmet()`.',
];

function isWeb(ctx: RuleContext): boolean {
  return ctx.project.kinds.includes('web');
}

interface MissingHeaderSpec {
  id: string;
  title: string;
  header: HeaderName;
  severity: 'high' | 'medium' | 'low';
  cwe: string[];
  asvs: string[];
  knowledgeId: string;
  remediationHint: string;
}

function missingHeaderRule(spec: MissingHeaderSpec): Rule {
  return {
    id: spec.id,
    title: spec.title,
    scope: 'web',
    requires: ['text'],
    knowledgeId: spec.knowledgeId,
    cwe: spec.cwe,
    asvs: spec.asvs,
    run(ctx) {
      if (!isWeb(ctx)) return;
      if (extractHeaders(ctx.files).has(spec.header)) return;

      ctx.report({
        ruleId: spec.id,
        title: spec.title,
        severity: spec.severity,
        confidence: 'tentative',
        evidence: [configAnchor(ctx.files,
          `The \`${spec.header}\` header was not found in this project's configuration.`)],
        cwe: spec.cwe,
        asvs: spec.asvs,
        knowledgeId: spec.knowledgeId,
        remediationHint: spec.remediationHint,
        scope: 'web',
        limitations: CANNOT_SEE_RUNTIME,
      });
    },
  };
}

const cspMissing = missingHeaderRule({
  id: 'header/csp-missing',
  title: 'No Content Security Policy',
  header: 'content-security-policy',
  severity: 'high',
  // CWE-1021 (Improper Restriction of Rendered UI Layers or Frames) describes
  // only framing/clickjacking; correct for `header/frame-ancestors-missing`, but
  // not for a missing CSP as a whole. A missing CSP is, as a class, "the
  // protection mechanism is absent entirely": CWE-693.
  cwe: ['CWE-693'],
  asvs: ['V3.4.3'],
  knowledgeId: 'web/security-headers-csp',
  remediationHint:
    "Add a strict CSP: `default-src 'self'; object-src 'none'; base-uri 'self'; " +
    "frame-ancestors 'none'`. If you need inline script, use a per-request nonce rather " +
    "than `'unsafe-inline'`. Shipping it first as `Content-Security-Policy-Report-Only` and " +
    'collecting violations is the safe way to migrate without breaking the site.',
});

const hstsMissing = missingHeaderRule({
  id: 'header/hsts-missing',
  title: 'No HTTP Strict Transport Security',
  header: 'strict-transport-security',
  severity: 'medium',
  cwe: ['CWE-319'],
  asvs: ['V3.4.1'],
  knowledgeId: 'web/security-headers-csp',
  remediationHint:
    'Add `Strict-Transport-Security: max-age=63072000; includeSubDomains; preload`. ' +
    'Do not add `includeSubDomains` unless every subdomain serves HTTPS — doing so makes a ' +
    'working subdomain unreachable.',
});

const nosniffMissing = missingHeaderRule({
  id: 'header/x-content-type-options-missing',
  title: 'No X-Content-Type-Options',
  header: 'x-content-type-options',
  severity: 'low',
  cwe: ['CWE-430'],
  asvs: ['V3.4.4'],
  knowledgeId: 'web/security-headers-csp',
  remediationHint:
    'Add `X-Content-Type-Options: nosniff`. A one-line change; it stops the browser from ' +
    'guessing the content type and executing an uploaded file as script.',
});

const UNSAFE_INLINE = "'unsafe-inline'";

/**
 * Sources that neutralise `'unsafe-inline'`. If one of these is present the
 * browser ignores `'unsafe-inline'` — so the combination is not a hole, it is a
 * deliberate fallback for old browsers.
 *
 * `'strict-dynamic'` belongs to the same group and is part of Google's
 * recommended "Strict CSP" pattern (`'nonce-…' 'strict-dynamic' 'unsafe-inline'
 * https:`). Not counting it meant issuing a false finding against a correctly
 * configured modern site — and doing so through the one `certain` rule in this
 * file.
 *
 * At least one character is required for nonce and hash: `'nonce-'` is not a
 * valid source under the CSP grammar and the browser ignores it.
 */
const NEUTRALISES_UNSAFE_INLINE =
  /^'(?:nonce-[A-Za-z0-9+/=_-]+|sha(?:256|384|512)-[A-Za-z0-9+/=_-]+|strict-dynamic)'$/i;

const cspUnsafeInline: Rule = {
  id: 'header/csp-unsafe-inline',
  title: "'unsafe-inline' in CSP script-src",
  scope: 'web',
  requires: ['text'],
  knowledgeId: 'web/security-headers-csp',
  cwe: ['CWE-79'],
  asvs: ['V3.4.3'],
  run(ctx) {
    if (!isWeb(ctx)) return;
    const hit = extractHeaders(ctx.files).get('content-security-policy');
    // A CSP whose value cannot be read cannot be audited. Reporting it as a
    // finding would be guessing; staying silent is already visible in the
    // coverage statement.
    if (hit?.value === undefined) return;

    const directive = effectiveDirective(parseCsp(hit.value), 'script-src');
    if (directive === undefined) return;
    if (!directive.some((token) => token.toLowerCase() === UNSAFE_INLINE)) return;
    // If a nonce, hash or strict-dynamic is present, modern browsers ignore
    // `'unsafe-inline'`; that is a deliberate fallback pattern for old
    // browsers.
    if (directive.some((token) => NEUTRALISES_UNSAFE_INLINE.test(token))) return;

    // `extractHeaders` fills the `file` field only from `ctx.files`, so the
    // lookup cannot fail here — and there is no need for a fallback path that
    // would print the raw `hit.value` unmasked. The single path goes through the
    // single masking point (`evidenceAt`).
    const file = ctx.files.find((f) => f.path === hit.file)!;
    const evidence = evidenceAt(hit.file, file.source, indexOfLine(file.source, hit.line),
      'This policy permits inline script execution.');

    ctx.report({
      ruleId: cspUnsafeInline.id,
      title: cspUnsafeInline.title,
      severity: 'high',
      confidence: 'certain',
      evidence: [evidence],
      cwe: cspUnsafeInline.cwe,
      asvs: cspUnsafeInline.asvs,
      knowledgeId: cspUnsafeInline.knowledgeId,
      remediationHint:
        "Remove `'unsafe-inline'` from script-src. If you need inline script, generate a " +
        'random nonce per request and write it both into the header and into the ' +
        '`<script nonce="…">` tag; a fixed nonce provides no protection. For third-party ' +
        "scripts, allow them by hash (`'sha256-…'`).",
      scope: 'web',
    });
  },
};

/**
 * The only two `X-Frame-Options` values that actually protect. Invented values
 * such as `ALLOWALL` give no protection at all, and `ALLOW-FROM` is supported by
 * no modern browser. Treating the PRESENCE of the header as protection meant
 * staying silent in exactly these cases.
 */
const PROTECTIVE_XFO = /^(?:deny|sameorigin)$/i;

function indexOfLine(source: string, line: number): number {
  const lines = source.split('\n');
  let index = 0;
  for (let i = 0; i < line - 1 && i < lines.length; i += 1) index += lines[i]!.length + 1;
  return index;
}

const frameAncestorsMissing: Rule = {
  id: 'header/frame-ancestors-missing',
  title: 'No framing protection (frame-ancestors / X-Frame-Options)',
  scope: 'web',
  requires: ['text'],
  knowledgeId: 'web/security-headers-csp',
  cwe: ['CWE-1021'],
  asvs: ['V3.4.6'],
  run(ctx) {
    if (!isWeb(ctx)) return;
    const hits = extractHeaders(ctx.files);
    const xfo = hits.get('x-frame-options');
    // If the value cannot be read, no judgement is possible — under the three-state doctrine, stay silent.
    if (xfo !== undefined && xfo.value === undefined) return;
    if (xfo?.value !== undefined && PROTECTIVE_XFO.test(xfo.value.trim())) return;

    const csp = hits.get('content-security-policy');
    // If a CSP is present but its value cannot be read, whether it contains
    // `frame-ancestors` is unknowable. Counting the unknown as "missing" is the
    // fastest way to present work done correctly as a mistake.
    if (csp !== undefined && csp.value === undefined) return;
    if (csp?.value !== undefined && parseCsp(csp.value).has('frame-ancestors')) return;

    const note = xfo?.value !== undefined
      ? `\`X-Frame-Options: ${xfo.value.trim()}\` provides no protection, and there is no CSP \`frame-ancestors\` directive either.`
      : 'Neither a CSP `frame-ancestors` directive nor an `X-Frame-Options` header was found.';

    ctx.report({
      ruleId: frameAncestorsMissing.id,
      title: frameAncestorsMissing.title,
      severity: 'medium',
      confidence: 'tentative',
      evidence: [configAnchor(ctx.files, note)],
      cwe: frameAncestorsMissing.cwe,
      asvs: frameAncestorsMissing.asvs,
      knowledgeId: frameAncestorsMissing.knowledgeId,
      remediationHint:
        "Add `frame-ancestors 'none'` to the CSP (or `'self'`, or a list of allowed origins, " +
        'if your site needs to be embedded elsewhere). `X-Frame-Options` can be kept alongside ' +
        'it for old browsers, but is not sufficient on its own.',
      scope: 'web',
      limitations: CANNOT_SEE_RUNTIME,
    });
  },
};

export const headerRules: Rule[] = [
  cspMissing,
  cspUnsafeInline,
  hstsMissing,
  nosniffMissing,
  frameAncestorsMissing,
];

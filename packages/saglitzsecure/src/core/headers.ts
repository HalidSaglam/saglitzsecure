import { lineNumberAt } from './text.js';
import type { ScannedFile } from './types.js';

export const HEADER_NAMES = [
  'content-security-policy',
  'strict-transport-security',
  'x-content-type-options',
  'x-frame-options',
  'referrer-policy',
  'permissions-policy',
] as const;

export type HeaderName = (typeof HEADER_NAMES)[number];

export type HeaderSource =
  | 'next-config' | 'vercel-json' | 'middleware' | 'headers-file' | 'netlify-toml' | 'helmet' | 'source';

export interface HeaderHit {
  name: HeaderName;
  /** Undefined when the value cannot be read — sources like helmet declare the header without giving its value. */
  value?: string;
  file: string;
  line: number;
  source: HeaderSource;
}

export function parseCsp(value: string): Map<string, string[]> {
  const out = new Map<string, string[]>();
  for (const part of value.split(';')) {
    const tokens = part.trim().split(/\s+/).filter((t) => t !== '');
    const name = tokens.shift();
    if (name === undefined) continue;
    const key = name.toLowerCase();
    // If a directive is repeated in a CSP, the browser enforces the FIRST one
    // and ignores the rest. Letting the last writer win would mean evaluating
    // the opposite of the policy that is actually enforced.
    if (!out.has(key)) out.set(key, tokens);
  }
  return out;
}

/** When a CSP directive is absent, `default-src` takes over; a rule has to know that. */
export function effectiveDirective(
  csp: ReadonlyMap<string, string[]>,
  name: string,
): string[] | undefined {
  return csp.get(name) ?? csp.get('default-src');
}

function sourceOf(path: string): HeaderSource {
  const base = path.split('/').pop() ?? '';
  if (base.startsWith('next.config.')) return 'next-config';
  if (base === 'vercel.json') return 'vercel-json';
  if (base === '_headers') return 'headers-file';
  if (base === 'netlify.toml') return 'netlify-toml';
  if (/^(middleware|proxy)\.(ts|js|mjs)$/.test(base)) return 'middleware';
  return 'source';
}

/**
 * Reads a header's value from the text immediately following its name. The four
 * quoted forms are tried against the `after` window; the unquoted `_headers`
 * form is additionally tried against the whole line (`restOfLine`), because the
 * fixed 600-character window silently truncates long, multi-source CSP values.
 * All of this is at the text level — no configuration file is ever executed
 * (spec §6.1).
 */
const QUOTED_VALUE_PATTERNS: readonly RegExp[] = [
  /^["']?\s*,\s*["']?value["']?\s*:\s*(["'`])([\s\S]*?)\1/,   // { key: 'X', value: 'v' }
  /^["']?\s*,\s*(["'`])([\s\S]*?)\1\s*\)/,                     // .set('X', 'v')
  /^["']?\s*:\s*(["'`])([\s\S]*?)\1/,                          // 'X': 'v'
  /^["']?\s*=\s*(["'`])([\s\S]*?)\1/,                          // X = "v"   (toml)
];

const BARE_VALUE_PATTERN = /^\s*:[ \t]*([^\r\n]+)/;          // X: v      (_headers)

const NAME_BOUNDARY = /[A-Za-z0-9-]/;

/**
 * A header name should only count where a declaration can occur — not where a
 * value occurs. Otherwise the text `report-uri /x-frame-options` inside a CSP
 * value records X-Frame-Options as "declared but unreadable"; Task 8 then
 * confuses that with the legitimate helmet case and silently passes over a
 * protection that is genuinely missing.
 *
 * A name counts when it is preceded by a declaration boundary (start of line,
 * `(`, `,`, `{`, `[`, `:`, `;`) and followed by a value introducer (`,`, `:`,
 * `=`, `)`); a single quote character may be skipped on either side.
 */
const DECLARATION_BEFORE = /(?:^|[(,{\[:;\n])\s*["'`]?\s*$/;
const VALUE_INTRODUCER_AFTER = /^["'`]?\s*[,:=)]/;

function readValue(after: string, restOfLine: string): string | undefined {
  for (const pattern of QUOTED_VALUE_PATTERNS) {
    const match = pattern.exec(after);
    if (match === null) continue;
    const captured = match[2] ?? match[1];
    if (captured === undefined) continue;
    const value = captured.trim();
    // A value carrying an unresolved template variable is not the value the
    // browser will see. Returning `undefined` — "declared but unreadable" — is
    // the only honest answer here; a made-up string would enter the report
    // looking like the real policy.
    if (value.includes('${')) return undefined;
    if (value !== '') return value;
  }
  const bareMatch = BARE_VALUE_PATTERN.exec(restOfLine);
  if (bareMatch !== null) {
    const captured = bareMatch[1];
    if (captured !== undefined) {
      const value = captured.trim();
      if (value.includes('${')) return undefined;
      if (value !== '') return value;
    }
  }
  return undefined;
}

const HELMET_CALL = /\bhelmet\s*\(/;

/** In a real project `helmet` always comes from somewhere; if it does not, this call is not that library. */
const HELMET_IMPORT = /(?:from\s+['"]helmet['"]|require\(\s*['"]helmet['"]\s*\))/;

/**
 * If the same file declares something locally named `helmet`, the call refers to
 * that instead. `const helmet = require('helmet')` is the exception: the
 * right-hand side imports the npm package rather than naming something local —
 * the negative lookahead excludes it.
 */
const HELMET_LOCAL_DECLARATION =
  /\b(?:function\s+helmet\s*\(|(?:const|let|var)\s+helmet\s*=(?!\s*require\(\s*['"]helmet['"]\s*\)))/;

/** The headers helmet sets by default. Their values cannot be read. */
const HELMET_DEFAULTS: readonly HeaderName[] = [
  'content-security-policy',
  'strict-transport-security',
  'x-content-type-options',
  'x-frame-options',
  'referrer-policy',
];

export function extractHeaders(files: readonly ScannedFile[]): Map<HeaderName, HeaderHit> {
  const hits = new Map<HeaderName, HeaderHit>();

  function record(hit: HeaderHit): void {
    const existing = hits.get(hit.name);
    // A hit that has a value always beats one that does not. Between two hits
    // that both have values, the LAST one wins: that is `setHeader` semantics,
    // and in configuration arrays a later entry also overrides an earlier one.
    if (existing === undefined || hit.value !== undefined) hits.set(hit.name, hit);
  }

  for (const file of files) {
    // Markdown and similar prose files are not configuration; a header name
    // occurring inside one is part of a sentence, not a declaration.
    if (/\.(md|mdx|txt)$/i.test(file.path)) continue;

    const lower = file.source.toLowerCase();
    const source = sourceOf(file.path);

    for (const name of HEADER_NAMES) {
      let from = 0;
      for (;;) {
        const index = lower.indexOf(name, from);
        if (index < 0) break;
        from = index + name.length;

        const beforeChar = file.source[index - 1];
        const afterChar = file.source[index + name.length];
        if (beforeChar !== undefined && NAME_BOUNDARY.test(beforeChar)) continue;
        // `Content-Security-Policy-Report-Only` is not an enforcing header.
        if (afterChar !== undefined && NAME_BOUNDARY.test(afterChar)) continue;

        const before = file.source.slice(Math.max(0, index - 40), index);
        const afterName = file.source.slice(index + name.length, index + name.length + 8);
        if (!DECLARATION_BEFORE.test(before)) continue;
        if (!VALUE_INTRODUCER_AFTER.test(afterName)) continue;

        const lineEnd = file.source.indexOf('\n', index);
        const restOfLine = file.source.slice(
          index + name.length,
          lineEnd < 0 ? file.source.length : lineEnd,
        );
        const value = readValue(
          file.source.slice(index + name.length, index + name.length + 600),
          restOfLine,
        );
        const hit: HeaderHit = {
          name,
          file: file.path,
          line: lineNumberAt(file.source, index),
          source,
        };
        if (value !== undefined) hit.value = value;
        record(hit);
      }
    }

    if (
      HELMET_CALL.test(file.source) &&
      HELMET_IMPORT.test(file.source) &&
      !HELMET_LOCAL_DECLARATION.test(file.source)
    ) {
      const index = file.source.search(HELMET_CALL);
      for (const name of HELMET_DEFAULTS) {
        record({ name, file: file.path, line: lineNumberAt(file.source, index), source: 'helmet' });
      }
    }
  }

  return hits;
}

import { describe, expect, it } from 'vitest';
import { effectiveDirective, extractHeaders, parseCsp } from '../src/core/headers.js';
import type { ScannedFile } from '../src/core/types.js';

describe('parseCsp', () => {
  it('splits directives and their sources', () => {
    const csp = parseCsp("default-src 'self'; script-src 'self' 'unsafe-inline' cdn.example.com");
    expect(csp.get('default-src')).toEqual(["'self'"]);
    expect(csp.get('script-src')).toEqual(["'self'", "'unsafe-inline'", 'cdn.example.com']);
  });

  it('handles a directive with no sources', () => {
    expect(parseCsp('upgrade-insecure-requests').get('upgrade-insecure-requests')).toEqual([]);
  });

  it('lowercases directive names and tolerates extra whitespace', () => {
    expect(parseCsp("  Script-SRC   'self'  ;  ").get('script-src')).toEqual(["'self'"]);
  });

  it('keeps the first occurrence of a repeated directive, as a browser does', () => {
    const csp = parseCsp("default-src 'self'; default-src 'none'");
    expect(csp.get('default-src')).toEqual(["'self'"]);
  });
});

describe('effectiveDirective', () => {
  it('falls back to default-src when the directive is absent', () => {
    const csp = parseCsp("default-src 'self'");
    expect(effectiveDirective(csp, 'script-src')).toEqual(["'self'"]);
  });

  it('prefers the explicit directive over default-src', () => {
    const csp = parseCsp("default-src 'none'; script-src 'self'");
    expect(effectiveDirective(csp, 'script-src')).toEqual(["'self'"]);
  });

  it('returns undefined when neither is present', () => {
    expect(effectiveDirective(parseCsp("img-src 'self'"), 'script-src')).toBeUndefined();
  });
});

function files(list: Array<[string, string]>): ScannedFile[] {
  return list.map(([path, source]) => ({ path, source }));
}

describe('extractHeaders', () => {
  it('reads the Next.js headers() key/value shape', () => {
    const hits = extractHeaders(files([['next.config.js', `
      module.exports = {
        async headers() {
          return [{ source: '/(.*)', headers: [
            { key: 'Content-Security-Policy', value: "default-src 'self'" },
            { key: 'Strict-Transport-Security', value: 'max-age=63072000' },
          ]}];
        },
      };
    `]]));
    expect(hits.get('content-security-policy')?.value).toBe("default-src 'self'");
    expect(hits.get('strict-transport-security')?.value).toBe('max-age=63072000');
    expect(hits.get('content-security-policy')?.source).toBe('next-config');
  });

  it('reads the vercel.json key/value shape without parsing JSON', () => {
    const hits = extractHeaders(files([['vercel.json',
      '{"headers":[{"source":"/(.*)","headers":[{"key":"X-Content-Type-Options","value":"nosniff"}]}]}']]));
    expect(hits.get('x-content-type-options')?.value).toBe('nosniff');
    expect(hits.get('x-content-type-options')?.source).toBe('vercel-json');
  });

  it('reads middleware set/setHeader/header calls', () => {
    const hits = extractHeaders(files([['middleware.ts',
      `res.headers.set('Referrer-Policy', 'no-referrer');\n` +
      `reply.header('X-Frame-Options', 'DENY');\n` +
      `res.setHeader('Strict-Transport-Security', 'max-age=63072000');`]]));
    expect(hits.get('referrer-policy')?.value).toBe('no-referrer');
    expect(hits.get('x-frame-options')?.value).toBe('DENY');
    expect(hits.get('strict-transport-security')?.value).toBe('max-age=63072000');
  });

  it('does not truncate a long CSP value in a _headers file at the 600-char window', () => {
    const domains = Array.from({ length: 40 }, (_, i) => `https://cdn${i}.example.com`).join(' ');
    const csp = `default-src 'self'; script-src 'self' ${domains}`;
    expect(csp.length).toBeGreaterThan(600);
    const hits = extractHeaders(files([['_headers', `/*\n  Content-Security-Policy: ${csp}\n`]]));
    expect(hits.get('content-security-policy')?.value).toBe(csp);
  });

  it('reads a Netlify/Cloudflare _headers file', () => {
    const hits = extractHeaders(files([['_headers', '/*\n  X-Frame-Options: SAMEORIGIN\n']]));
    expect(hits.get('x-frame-options')?.value).toBe('SAMEORIGIN');
    expect(hits.get('x-frame-options')?.line).toBe(2);
  });

  it('records helmet as declaring headers whose values it cannot read', () => {
    const hits = extractHeaders(files([['server.ts', "import helmet from 'helmet';\napp.use(helmet());"]]));
    expect(hits.get('content-security-policy')?.source).toBe('helmet');
    expect(hits.get('content-security-policy')?.value).toBeUndefined();
    expect(hits.get('strict-transport-security')).toBeDefined();
  });

  // ── negatif fixture'lar ──
  it('does not treat Content-Security-Policy-Report-Only as the enforcing header', () => {
    const hits = extractHeaders(files([['next.config.js',
      `{ key: 'Content-Security-Policy-Report-Only', value: "default-src 'self'" }`]]));
    expect(hits.get('content-security-policy')).toBeUndefined();
  });

  it('does not pick up a header name that appears inside prose', () => {
    const hits = extractHeaders(files([['README.md',
      'We should add a Content-Security-Policy one day.']]));
    expect(hits.get('content-security-policy')).toBeUndefined();
  });

  it('does not register a header name that appears inside another header value', () => {
    const hits = extractHeaders(files([['next.config.js',
      `{ key: 'Content-Security-Policy', value: "default-src 'self'; report-uri /x-frame-options" }`]]));
    expect(hits.get('content-security-policy')?.value).toContain('report-uri');
    expect(hits.get('x-frame-options')).toBeUndefined();
  });

  it('still records a header declared next to a report-only one', () => {
    const hits = extractHeaders(files([['next.config.js',
      `{ key: 'Content-Security-Policy-Report-Only', value: "default-src 'self'" },\n` +
      `{ key: 'Content-Security-Policy', value: "default-src 'none'" }`]]));
    expect(hits.get('content-security-policy')?.value).toBe("default-src 'none'");
  });

  it('does not fabricate a value from an unresolved template literal', () => {
    const hits = extractHeaders(files([['server.ts',
      'res.setHeader("Strict-Transport-Security", `max-age=${age}`);']]));
    expect(hits.get('strict-transport-security')).toBeDefined();
    expect(hits.get('strict-transport-security')?.value).toBeUndefined();
  });

  it('keeps the later declaration when the same header is set twice in one file', () => {
    const hits = extractHeaders(files([['middleware.ts',
      `res.headers.set('X-Frame-Options', 'SAMEORIGIN');\nres.headers.set('X-Frame-Options', 'DENY');`]]));
    expect(hits.get('x-frame-options')?.value).toBe('DENY');
  });

  it('does not treat a bare function named helmet as the helmet library', () => {
    const hits = extractHeaders(files([['server.ts',
      "function helmet() { return {}; }\napp.use(helmet());"]]));
    expect(hits.get('content-security-policy')).toBeUndefined();
  });

  it('does not treat a helmet call as the library when nothing imports it', () => {
    const hits = extractHeaders(files([['server.ts', 'app.use(helmet());']]));
    expect(hits.get('content-security-policy')).toBeUndefined();
  });

  it('recognises a CommonJS require of helmet as the library', () => {
    const hits = extractHeaders(files([['server.ts',
      "const helmet = require('helmet');\napp.use(helmet());"]]));
    expect(hits.get('content-security-policy')?.source).toBe('helmet');
  });

  it('prefers a hit that carries a value over one that does not', () => {
    const hits = extractHeaders(files([
      ['server.ts', "import helmet from 'helmet';\napp.use(helmet());"],
      ['next.config.js', `{ key: 'Content-Security-Policy', value: "default-src 'none'" }`],
    ]));
    expect(hits.get('content-security-policy')?.value).toBe("default-src 'none'");
  });
});

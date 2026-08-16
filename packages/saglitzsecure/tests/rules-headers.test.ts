import { describe, expect, it } from 'vitest';
import { runRules } from '../src/core/registry.js';
import { headerRules } from '../src/core/rules/headers.js';
import type { ProjectProfile, ScannedFile } from '../src/core/types.js';

const web: ProjectProfile = { root: '/r', kinds: ['web'], framework: ['next'] };
const apple: ProjectProfile = { root: '/r', kinds: ['apple'], framework: [] };

function run(files: ScannedFile[], ruleId: string, project = web) {
  return runRules(headerRules.filter((r) => r.id === ruleId), { files, project },
    new Set(['text'])).findings;
}

const pkg: ScannedFile = { path: 'package.json', source: '{"name":"app"}' };

function nextConfig(headers: string): ScannedFile {
  return { path: 'next.config.js', source: `module.exports = { async headers() { return [${headers}]; } };` };
}

describe('header/csp-missing', () => {
  it('flags a web project with no CSP anywhere', () => {
    const f = run([pkg], 'header/csp-missing');
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe('high');
    expect(f[0]!.confidence).toBe('tentative');
    expect(f[0]!.limitations?.join(' ')).toContain('CDN');
  });

  it('does not flag when a CSP is declared', () => {
    expect(run([pkg, nextConfig(`{ key: 'Content-Security-Policy', value: "default-src 'self'" }`)],
      'header/csp-missing')).toHaveLength(0);
  });

  it('does not flag when helmet declares it, even though the value is unreadable', () => {
    expect(run([pkg, { path: 'server.ts', source: "import helmet from 'helmet';\napp.use(helmet());" }],
      'header/csp-missing')).toHaveLength(0);
  });

  it('does not run on a project that is not a web project', () => {
    expect(run([{ path: 'App.swift', source: 'import SwiftUI' }], 'header/csp-missing', apple))
      .toHaveLength(0);
  });
});

describe('header/csp-unsafe-inline', () => {
  it('flags unsafe-inline in script-src', () => {
    const f = run([pkg, nextConfig(
      `{ key: 'Content-Security-Policy', value: "script-src 'self' 'unsafe-inline'" }`)],
      'header/csp-unsafe-inline');
    expect(f).toHaveLength(1);
    expect(f[0]!.confidence).toBe('certain');
  });

  it('flags unsafe-inline inherited from default-src', () => {
    expect(run([pkg, nextConfig(
      `{ key: 'Content-Security-Policy', value: "default-src 'self' 'unsafe-inline'" }`)],
      'header/csp-unsafe-inline')).toHaveLength(1);
  });

  it('does not flag when a nonce is present, which neutralises unsafe-inline', () => {
    expect(run([pkg, nextConfig(
      `{ key: 'Content-Security-Policy', value: "script-src 'self' 'unsafe-inline' 'nonce-abc123'" }`)],
      'header/csp-unsafe-inline')).toHaveLength(0);
  });

  it('does not flag a strict CSP', () => {
    expect(run([pkg, nextConfig(
      `{ key: 'Content-Security-Policy', value: "default-src 'self'" }`)],
      'header/csp-unsafe-inline')).toHaveLength(0);
  });

  it('does not flag when the CSP value cannot be read', () => {
    expect(run([pkg, { path: 'server.ts', source: "import helmet from 'helmet';\napp.use(helmet());" }],
      'header/csp-unsafe-inline')).toHaveLength(0);
  });

  it('does not flag unsafe-inline in style-src, which this rule does not cover', () => {
    expect(run([pkg, nextConfig(
      `{ key: 'Content-Security-Policy', value: "default-src 'self'; style-src 'unsafe-inline'" }`)],
      'header/csp-unsafe-inline')).toHaveLength(0);
  });

  it('does not flag strict-dynamic, which also neutralises unsafe-inline', () => {
    expect(run([pkg, nextConfig(
      `{ key: 'Content-Security-Policy', value: "script-src 'strict-dynamic' 'unsafe-inline' https:" }`)],
      'header/csp-unsafe-inline')).toHaveLength(0);
  });

  it('does not flag the recommended strict CSP pattern', () => {
    expect(run([pkg, nextConfig(
      `{ key: 'Content-Security-Policy', value: "script-src 'nonce-r4nd0m' 'strict-dynamic' 'unsafe-inline' https:" }`)],
      'header/csp-unsafe-inline')).toHaveLength(0);
  });

  it('flags an empty nonce, which is not a valid source', () => {
    expect(run([pkg, nextConfig(
      `{ key: 'Content-Security-Policy', value: "script-src 'unsafe-inline' 'nonce-'" }`)],
      'header/csp-unsafe-inline')).toHaveLength(1);
  });

  it('matches source keywords case-insensitively', () => {
    expect(run([pkg, nextConfig(
      `{ key: 'Content-Security-Policy', value: "script-src 'UNSAFE-INLINE'" }`)],
      'header/csp-unsafe-inline')).toHaveLength(1);
  });
});

describe('header/hsts-missing', () => {
  it('flags a missing HSTS header', () => {
    const f = run([pkg], 'header/hsts-missing');
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe('medium');
  });

  it('does not flag when HSTS is declared', () => {
    expect(run([pkg, nextConfig(
      `{ key: 'Strict-Transport-Security', value: 'max-age=63072000' }`)],
      'header/hsts-missing')).toHaveLength(0);
  });
});

describe('header/x-content-type-options-missing', () => {
  it('flags the missing header at low severity', () => {
    const f = run([pkg], 'header/x-content-type-options-missing');
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe('low');
  });

  it('does not flag when nosniff is set', () => {
    expect(run([pkg, nextConfig(`{ key: 'X-Content-Type-Options', value: 'nosniff' }`)],
      'header/x-content-type-options-missing')).toHaveLength(0);
  });
});

describe('header/frame-ancestors-missing', () => {
  it('flags when neither frame-ancestors nor X-Frame-Options is present', () => {
    expect(run([pkg], 'header/frame-ancestors-missing')).toHaveLength(1);
  });

  it('does not flag when CSP frame-ancestors is set', () => {
    expect(run([pkg, nextConfig(
      `{ key: 'Content-Security-Policy', value: "frame-ancestors 'none'" }`)],
      'header/frame-ancestors-missing')).toHaveLength(0);
  });

  it('does not flag when X-Frame-Options is set', () => {
    expect(run([pkg, nextConfig(`{ key: 'X-Frame-Options', value: 'DENY' }`)],
      'header/frame-ancestors-missing')).toHaveLength(0);
  });

  it('does not flag when a CSP exists but its value is unreadable', () => {
    expect(run([pkg, { path: 'server.ts', source: "import helmet from 'helmet';\napp.use(helmet());" }],
      'header/frame-ancestors-missing')).toHaveLength(0);
  });

  it('flags a non-protective X-Frame-Options value', () => {
    const f = run([pkg, nextConfig(`{ key: 'X-Frame-Options', value: 'ALLOWALL' }`)],
      'header/frame-ancestors-missing');
    expect(f).toHaveLength(1);
    expect(f[0]!.evidence[0].note).toContain('ALLOWALL');
  });

  it('accepts DENY and SAMEORIGIN, in any case', () => {
    expect(run([pkg, nextConfig(`{ key: 'X-Frame-Options', value: 'deny' }`)],
      'header/frame-ancestors-missing')).toHaveLength(0);
    expect(run([pkg, nextConfig(`{ key: 'X-Frame-Options', value: 'SameOrigin' }`)],
      'header/frame-ancestors-missing')).toHaveLength(0);
  });

  it('stays silent when X-Frame-Options is declared but its value cannot be read', () => {
    expect(run([pkg, { path: 'server.ts', source: "import helmet from 'helmet';\napp.use(helmet());" }],
      'header/frame-ancestors-missing')).toHaveLength(0);
  });
});

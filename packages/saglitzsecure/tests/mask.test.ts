import { describe, expect, it } from 'vitest';
import { maskSecrets } from '../src/core/mask.js';

describe('maskSecrets', () => {
  it('masks a Stripe live key but keeps a readable prefix', () => {
    const secret = 'sk_live_51HABCDEFGHIJKLMNOP';
    const out = maskSecrets(`const k = '${secret}';`);
    expect(out).not.toContain(secret);
    // Boundary assertion: the 10th character stays, the 11th must be GONE.
    // `not.toContain(secret.slice(10))` would not pin that — even if KEEP were
    // raised to 28, that tail substring would still not match exactly and the
    // assertion would pass silently.
    expect(out).toContain(secret.slice(0, 10));
    expect(out).not.toContain(secret.slice(0, 11));
  });

  // ── fix round 2, C4: `toContain('***')` alone passes even when the whole
  // secret plus a decorative `***` is present. Assert what is kept AND what
  // is gone, not just that a mask marker exists somewhere in the output. ──
  it.each([
    ['GitHub', 'ghp_abcdefghijklmnopqrstuvwxyz01'],
    ['AWS', 'AKIAIOSFODNN7EXAMPLE'],
    ['Google', 'AIzaSyA1bC2dE3fG4hI5jK6lM7nO8pQ9rS0tU'],
    ['Slack', 'xoxb-1234567890-abcdefghij'],
  ] as const)('masks a %s token, keeping only the first 10 characters', (_vendor, secret) => {
    const out = maskSecrets(secret);
    expect(out).not.toContain(secret);
    expect(out).toContain(secret.slice(0, 10));
    expect(out).not.toContain(secret.slice(0, 11));
  });

  it('masks a JWT', () => {
    const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r';
    const out = maskSecrets(jwt);
    expect(out).not.toContain(jwt);
    expect(out).toContain(jwt.slice(0, 10));
    expect(out).not.toContain(jwt.slice(0, 11));
  });

  it('collapses a PEM private key block', () => {
    const pem = '-----BEGIN RSA PRIVATE KEY-----\nMIIEow...\nAAAA\n-----END RSA PRIVATE KEY-----';
    const out = maskSecrets(pem);
    expect(out).not.toContain('MIIEow');
    expect(out).toContain('BEGIN PRIVATE KEY');
  });

  it('leaves ordinary source untouched', () => {
    const src = "const greeting = 'hello world'; // no secrets here";
    expect(maskSecrets(src)).toBe(src);
  });

  it('is idempotent', () => {
    const once = maskSecrets("token = 'ghp_abcdefghijklmnopqrstuvwxyz01'");
    expect(maskSecrets(once)).toBe(once);
  });
});

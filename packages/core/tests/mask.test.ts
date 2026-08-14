import { describe, expect, it } from 'vitest';
import { maskSecrets } from '../src/mask.js';

describe('maskSecrets', () => {
  it('masks a Stripe live key but keeps a readable prefix', () => {
    const out = maskSecrets("const k = 'sk_live_51HABCDEFGHIJKLMNOP';");
    expect(out).toContain('sk_live_51');
    expect(out).not.toContain('HIJKLMNOP');
    expect(out).toContain('***');
  });

  it('masks GitHub, AWS, Google and Slack tokens', () => {
    expect(maskSecrets('ghp_abcdefghijklmnopqrstuvwxyz01')).toContain('***');
    expect(maskSecrets('AKIAIOSFODNN7EXAMPLE')).toContain('***');
    expect(maskSecrets('AIzaSyA1bC2dE3fG4hI5jK6lM7nO8pQ9rS0tU')).toContain('***');
    expect(maskSecrets('xoxb-1234567890-abcdefghij')).toContain('***');
  });

  it('masks a JWT', () => {
    const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r';
    expect(maskSecrets(jwt)).not.toContain('dBjftJeZ4CVPmB92K27uhbUJU1p1r');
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

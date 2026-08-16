import { describe, expect, it } from 'vitest';
import { fingerprintOf } from '../src/core/fingerprint.js';

const base = {
  ruleId: 'secret/hardcoded-api-key',
  file: 'src/pay.ts',
  excerpt: "const k = 'sk_live_51***';",
};

describe('fingerprintOf', () => {
  it('is stable for the same input', () => {
    expect(fingerprintOf(base)).toBe(fingerprintOf({ ...base }));
  });

  it('is 16 lowercase hex characters', () => {
    expect(fingerprintOf(base)).toMatch(/^[0-9a-f]{16}$/);
  });

  // ── these three tests are the whole mechanism ──
  it('does not change when only surrounding whitespace differs', () => {
    expect(fingerprintOf({ ...base, excerpt: "  const k = 'sk_live_51***';  " }))
      .toBe(fingerprintOf(base));
    expect(fingerprintOf({ ...base, excerpt: "const  k   =  'sk_live_51***';" }))
      .toBe(fingerprintOf(base));
  });

  it('changes when the evidence content changes', () => {
    expect(fingerprintOf({ ...base, excerpt: "const k = process.env.KEY;" }))
      .not.toBe(fingerprintOf(base));
  });

  it('changes when the rule or the file changes', () => {
    expect(fingerprintOf({ ...base, ruleId: 'secret/public-prefix-leak' })).not.toBe(fingerprintOf(base));
    expect(fingerprintOf({ ...base, file: 'src/other.ts' })).not.toBe(fingerprintOf(base));
  });

  it('does not confuse a field boundary with content', () => {
    // With no separator, `a`+`bc` and `ab`+`c` would produce the same string.
    expect(fingerprintOf({ ruleId: 'a', file: 'bc', excerpt: 'x' }))
      .not.toBe(fingerprintOf({ ruleId: 'ab', file: 'c', excerpt: 'x' }));
    // And if the separator were a SPACE, these two would collide — a file path can contain spaces.
    expect(fingerprintOf({ ruleId: 'a', file: 'b c', excerpt: 'x' }))
      .not.toBe(fingerprintOf({ ruleId: 'a b', file: 'c', excerpt: 'x' }));
  });
});

import { describe, expect, it } from 'vitest';
import { evidenceAt, lineNumberAt, lineTextAt } from '../src/core/text.js';

const src = 'const a = 1;\nconst k = "sk_live_51ABCDEFGHIJ";\nconst b = 2;\n';

describe('lineNumberAt', () => {
  it('is 1-based', () => {
    expect(lineNumberAt(src, 0)).toBe(1);
  });

  it('finds the line of an offset on a later line', () => {
    expect(lineNumberAt(src, src.indexOf('sk_live'))).toBe(2);
  });

  it('handles an offset on the last line', () => {
    expect(lineNumberAt(src, src.indexOf('const b'))).toBe(3);
  });
});

describe('lineTextAt', () => {
  it('returns the full text of a 1-based line', () => {
    expect(lineTextAt(src, 2)).toBe('const k = "sk_live_51ABCDEFGHIJ";');
  });

  it('returns an empty string for an out-of-range line', () => {
    expect(lineTextAt(src, 99)).toBe('');
  });
});

describe('evidenceAt', () => {
  it('masks the excerpt it captures', () => {
    const secret = 'sk_live_51ABCDEFGHIJ';
    const e = evidenceAt('a.ts', src, src.indexOf('sk_live'));
    expect(e.line).toBe(2);
    expect(e.excerpt).not.toContain(secret);
    expect(e.excerpt).toContain(secret.slice(0, 10));
    expect(e.excerpt).not.toContain(secret.slice(0, 11));
  });

  it('trims a very long line so a minified bundle cannot flood the report', () => {
    const long = `const x = "${'a'.repeat(1000)}";`;
    const e = evidenceAt('a.js', long, 5);
    expect(e.excerpt.length).toBeLessThanOrEqual(203);
    expect(e.excerpt).toContain('…');
  });
});

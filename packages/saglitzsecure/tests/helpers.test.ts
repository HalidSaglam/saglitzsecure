import { describe, expect, it } from 'vitest';
import { first } from './helpers.js';

/**
 * `first` stands between fifteen assertions and a vacuous suite: if it ever
 * returned `undefined` instead of throwing, every `expect(step.…)` reading
 * through it would compare `undefined` to `undefined` and pass. So the guard is
 * made to bite here, in both directions.
 */
describe('first', () => {
  it('returns the leading element of a non-empty list', () => {
    expect(first([7, 8, 9], 'number')).toBe(7);
  });

  it('names the missing thing when the list is empty', () => {
    expect(() => first([], 'remediation step')).toThrow(
      'expected at least one remediation step, got an empty list',
    );
  });

  it('distinguishes an empty list from a list whose first element is undefined', () => {
    const holes: readonly (string | undefined)[] = [undefined, 'b'];
    expect(() => first(holes, 'diagnostic')).toThrow(
      'expected a diagnostic at index 0, got undefined',
    );
  });
});

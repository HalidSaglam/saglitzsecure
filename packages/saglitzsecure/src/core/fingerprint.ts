import { createHash } from 'node:crypto';

/**
 * A finding's identity across scans.
 *
 * It does NOT include the line number. The moment a fix is applied, lines shift;
 * a line-based identity would show every finding as "closed, and a new one
 * opened" at exactly the point where verification matters, making
 * `verify_fixes` useless.
 */
export type Fingerprint = string;

const LENGTH = 16;

/**
 * Takes three fields rather than a `Finding`: the fingerprint is computed WHILE
 * the `Finding` is being built, so at that point no `Finding` exists yet.
 *
 * `excerpt` is ALREADY masked at the call site (`evidenceAt`), so no raw secret
 * enters the hash input.
 */
export function fingerprintOf(input: {
  ruleId: string;
  file: string;
  excerpt: string;
}): Fingerprint {
  // Fields are joined with NUL, and the separator is written as an ESCAPE SEQUENCE (`\u0000`),
  // not as a raw byte — a raw NUL is invisible in the source and silently turns
  // into a space when the file is copied around.
  //
  // A space cannot be the separator: `excerpt` is already normalised to spaces
  // and file paths may contain spaces, so `ruleId='a', file='b c'` and
  // `ruleId='a b', file='c'` would produce the same string and two different
  // findings would collide on one fingerprint. NUL can appear in none of the
  // fields, which rules the collision out structurally.
  const normalised = [
    input.ruleId,
    input.file,
    input.excerpt.replace(/\s+/g, ' ').trim(),
  ].join('\u0000');

  return createHash('sha256').update(normalised, 'utf8').digest('hex').slice(0, LENGTH);
}
